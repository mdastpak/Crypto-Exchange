# Configuration

This document describes how the server is configured and which settings it currently uses.

## Loading order

1. **File.** The YAML file passed with `-config` is read. The default is `config/config.yaml`, which is not part of the repository. If the file does not exist, the embedded copy of [`config/config.example.yaml`](../config/config.example.yaml) is used instead, and the log says so. The `app` service of `docker-compose.yml` uses `config/config.compose.yaml`, which holds no secrets.
2. **Environment variables.** The variables listed in [Environment variables](#environment-variables) override the corresponding settings. A variable that is unset or empty leaves the setting unchanged.
3. **Defaults.** Numeric and string settings that are still zero or empty receive the defaults listed below.
4. **Validation.** The server stops with one message that lists every problem, one per line, each naming the setting and its environment variable, for example `rabbitmq.username (RABBITMQ_USER)`. A problem is any of the following:
   - a value in an environment variable that cannot be parsed, or a `server.mode` that is not a known mode;
   - a setting the server cannot start without, marked **required** below;
   - a value out of range, such as a port above 65535, a negative pool size, or an access token that lives longer than a day;
   - a TLS certificate and key that do not load;
   - in release mode, an insecure setting (see [Release mode](#release-mode)).

   Some problems are only logged as warnings outside release mode, such as an empty database password.

`${VAR}` placeholders in YAML files are **not** expanded. Keep secrets out of the file and set them with the environment variables.

## Release mode

With `server.mode: release` (`SERVER_MODE=release`), the server refuses to start with settings that are fine for development but not for production. It lists them all at once.

Release mode is the default ([#306](https://github.com/mdastpak/Crypto-Exchange/issues/306)): an instance that names no mode, in its file or with `SERVER_MODE`, runs in release mode, and so does the container image (`ENV SERVER_MODE=release`). Development opts out with `SERVER_MODE=debug`, as `.env.example`, `docker-compose.yml`, `config/config.example.yaml`, and `config/config.compose.yaml` do. In release mode, also:

- a missing configuration file stops the server, `admin`, and the market data worker; only development falls back to the embedded `config/config.example.yaml`. A file named with `-config` must exist in every mode;
- `deployment.region` must be named; the default `ir` is for development only;
- `keys.row_seals.mode` defaults to `enforce` when `keys.provider` is set; `report` must be named, and is logged at every start.

At start the server logs one line with its posture: the mode, the region, the row seal mode, whether sign-in codes are logged, and whether Swagger is served.

| Setting | Release mode needs |
| --- | --- |
| `server.tls.enabled`, `server.tls.behind_proxy` | TLS: either the server serves HTTPS itself, or `behind_proxy` says that a reverse proxy terminates TLS in front of it |
| `server.trusted_proxies` | Not empty when `server.tls.behind_proxy` is set, so that clients are not all seen with the proxy's address, also by the rate limits |
| `postgres.sslmode` | `require`, `verify-ca`, or `verify-full`. `disable`, `allow`, and `prefer` can talk to PostgreSQL without encryption. |
| `postgres.password` | Not empty, and not the default `postgres` |
| `postgres.migrations.mode` | `external`: the migrations are a step of the release, `admin migrate`, never part of a server's start. See [Database roles](#database-roles). |
| `postgres.migrations.password` | Empty: only the release step holds the migration role's password, never a server instance |
| `postgres.user` | Checked at startup, against the database: a role that cannot change the schema. It owns no table and not the schema, cannot create in the schema or the database, is not a superuser and has no `CREATEROLE`, `CREATEDB`, or `BYPASSRLS`, has no `TRUNCATE`, `REFERENCES`, or `TRIGGER` on any table, and can only read and insert into `audit_events`. |
| `redis.password` | Not empty |
| `rabbitmq.username`, `rabbitmq.password` | Not the default `guest` account |
| `redis.tls.enabled`, `rabbitmq.tls.enabled` | TLS to Redis and to RabbitMQ, or `tls.private_network: true`, which states that only a trusted private network, such as a service mesh that encrypts every hop, carries the connection. Sign-in codes and raw contacts cross RabbitMQ on their way to the delivery worker, and the Redis password and the token blacklist cross Redis, so neither may travel in the clear between hosts. |
| `server.cors.allowed_origins`, `websocket.allowed_origins` | No `"*"`, and only `https://` origins |
| `jwt.ssl.user.private_key`, `jwt.ssl.admin.private_key`, `server.tls.key_file` | Files that only their owner may write to (not checked on Windows). Read access is not checked, because container platforms mount secrets readable by every user of the container. |
| `otp.auth.dev_log_codes` | `false` |
| `keys.provider` | Set, not `local`, and a Transit address with `https`. The data keys protect the sign-in codes, the authenticator secrets of administrators, and the row seals, and every instance must share them. |
| `identity.mobile_ownership.provider` | Not `stub`, which matches every mobile number |
| `compliance.kyc.storage.use_tls` | `true` while `compliance.kyc.storage.endpoint` is set: the KYC documents reach their storage over HTTPS |
| `venues.credentials.provider` | `openbao`, with an `https` address, while a venue is enabled: release mode never reads the keys of the exchanges from a file. See [`venues`](#venues). |
| `venues.exchanges.<name>.base_url` | Empty, or an `https://` address |

`cmd/price-aggregator` runs the same checks of Redis and RabbitMQ, with the same messages, when it publishes to them: `redis.password`, `rabbitmq.username` and `rabbitmq.password`, and the TLS of each, with `price_aggregator.signing_key`. It also needs a host in `price_aggregator.health_addr` and `price_aggregator.min_providers` of at least 2 ([#454](https://github.com/mdastpak/Crypto-Exchange/issues/454)).

## Region of a release

A release is built for one region, set by `deployment.region` (`DEPLOYMENT_REGION`): `ir` (the default outside release mode; release mode needs it named) for Iran, or `international` for everywhere else. The binaries are the same; the region decides which features may be configured, and some defaults. A feature of one region is still turned on by its own settings, so an Iranian release can leave any of them off.

In an international release, the server and the market data worker refuse to start while a setting turns on a feature of the `ir` region, and list every such setting at once, with what to set instead:

| Feature | Setting that turns it on | Checked by |
| --- | --- | --- |
| The Shahkar check of Iranian mobile numbers ([#253](https://github.com/mdastpak/Crypto-Exchange/issues/253)) | `identity.mobile_ownership.provider` other than `none` | server |
| Codes by SMS through Kavenegar or sms.ir ([#371](https://github.com/mdastpak/Crypto-Exchange/issues/371)) | `kavenegar` or `smsir` in `notifications.sms.providers` (or `notifications.sms.provider`). An international release has no SMS until a provider outside Iran is added. | server |
| The Iranian exchanges, Nobitex, Wallex, Ramzinex, and Tabdeal | `market_data.sources.<name>.enabled`, and `price_aggregator.providers[].enabled` of the same names | market data worker, price aggregator |
| The Iranian venues on the public market data routes | `ir` in `market_data.api.regions` | server |
| Prices in tomans | `IRT` in `market_data.candles.quotes` | market data worker |
| A site for Iran | `IR` in the `countries` of a site in `sites.list` | server |
| Nobitex as a venue of the OTC trades ([#384](https://github.com/mdastpak/Crypto-Exchange/issues/384)) | `venues.exchanges.nobitex.enabled` | server |

The other way round, an `ir` release refuses a feature of the `international` region:

| Feature | Setting that turns it on | Checked by |
| --- | --- | --- |
| Sumsub as the KYC provider ([#72](https://github.com/mdastpak/Crypto-Exchange/issues/72)), which does not serve Iran | `compliance.kyc.providers[sumsub].enabled` | server |

The defaults that depend on the region:

| Setting | `ir` | `international` |
| --- | --- | --- |
| `market_data.api.regions` | empty: every region | `[global]` |
| `market_data.candles.quotes` | `[USDT, USD, IRT]` | `[USDT, USD]` |

A new feature that only one region may have adds itself to the table `regionFeatures` in `internal/config/region.go`, so that the check, and this list, cover it. Code that behaves differently by region reads `config.Config.Region()` (package `internal/region`), never the raw string.

## Command-line flags and process environment

| Name | Default | Description |
| --- | --- | --- |
| `-config` | `config/config.yaml` | Path to the configuration file |
| `-migrations` | `file://internal/db/migrations` | golang-migrate source URL. The default is relative to the working directory, so start the server from the repository root. |

## Settings in use

### `deployment`

| Key | Default | Description |
| --- | --- | --- |
| `region` | `ir`, outside release mode | `ir` or `international`, case-insensitive. Release mode needs it named ([#306](https://github.com/mdastpak/Crypto-Exchange/issues/306)). See [Region of a release](#region-of-a-release). Any other value stops the server and the worker. |

### `server`

| Key | Default | Description |
| --- | --- | --- |
| `ip` | none | Listen address, for example `0.0.0.0`. Empty listens on every interface. |
| `port` | **required** | Listen port, for example `8080` |
| `read_timeout_seconds` | `10` | HTTP read timeout |
| `write_timeout_seconds` | `10` | HTTP write timeout |
| `idle_timeout_seconds` | `120` | HTTP keep-alive idle timeout |
| `mode` | `release` | `debug`, `release`, or `test`. An instance that names none runs in release mode ([#306](https://github.com/mdastpak/Crypto-Exchange/issues/306)); development sets `debug`. Sets Gin's mode, and `release` turns on the [release checks](#release-mode). Any other value stops the server. `SERVER_MODE` overrides it, and so does `GIN_MODE`, its older name. |
| `trusted_proxies` | `[]` | IP addresses or CIDR ranges of reverse proxies whose `X-Forwarded-For` and `X-Real-IP` headers are trusted. With an empty list the client address is the TCP peer address, and forwarding headers are ignored. Behind a load balancer or ingress, list only its addresses; otherwise clients can spoof their address and bypass IP-based rate limits. An invalid entry stops the server at startup. |
| `admin_listen_addr` | empty | A second address, `host:port`, for the [admin routes](#where-the-admin-routes-are-served) ([#308](https://github.com/mdastpak/Crypto-Exchange/issues/308)), such as `10.0.0.5:8444` on a private interface. With it, the main address answers `/api/v1/admin/*` with `404`, and the admin address serves only those routes and the health probes. It uses the same TLS settings, limits, and timeouts, and stops with the server. It must differ from the address of the server; an address that cannot be bound stops the start. |
| `swagger.enabled` | unset | Serves the Swagger UI at `/swagger/index.html`. When it is not set, the UI is served outside release mode only. |
| `max_body_bytes` | `1048576` | The largest request body accepted, in bytes. A larger body gets `413`. |
| `shutdown_timeout_seconds` | `30` | How long a shutdown may take in total, from `SIGINT` or `SIGTERM` until the connections to PostgreSQL, Redis, and RabbitMQ are closed. It includes `drain_seconds`. The orchestrator must wait longer before it kills the process, or the shutdown is cut short: Docker's `stop_grace_period` is 10 seconds by default, and `docker-compose.yml` sets it to 40; Kubernetes' `terminationGracePeriodSeconds` is 30 by default. See [Shutdown](architecture.md#startup-and-shutdown). |
| `drain_seconds` | `0` | How long the instance keeps serving after `/system/ready` turns `503` at shutdown, so that load balancers stop sending it requests before it stops accepting them. Set it to a little more than the readiness interval of the load balancer. It must be less than `shutdown_timeout_seconds`. |
| `tls.enabled` | `false` | Serve HTTPS with `ListenAndServeTLS` |
| `tls.cert_file`, `tls.key_file` | none | Certificate and key paths, used when TLS is enabled. The server checks at startup that they load as a pair. |
| `tls.behind_proxy` | `false` | A reverse proxy terminates TLS in front of the server, which then serves plain HTTP to it. Release mode needs TLS one way or the other. |
| `hsts.enabled` | unset | Sends `Strict-Transport-Security` on every response. When it is not set, the header is sent when `tls.enabled` or `tls.behind_proxy` is true. Browsers ignore it on plain HTTP. |
| `hsts.max_age_seconds` | `31536000` | How long browsers remember to use HTTPS only, one year by default |
| `hsts.include_subdomains` | `false` | Adds `includeSubDomains`. Turn it on only when every subdomain serves HTTPS. |
| `cors.allowed_origins` | `[]` | Browser origins (`scheme://host[:port]`, for example `https://app.example.com` or `http://localhost:3000`) that may call the API across origins with credentials. Matching is exact and case-insensitive. With an empty list, no cross-origin access is granted. A wildcard (`"*"`), a path, or any other malformed entry stops the server at startup, because a wildcard combined with credentials would let any site read authenticated responses. |

### `postgres`

| Key | Default | Description |
| --- | --- | --- |
| `host`, `port`, `user`, `dbname` | **required** | Connection settings. `hosts` can replace `host` and `port`. |
| `password` | none | Database password. Set it with `POSTGRES_PASSWORD`. Any character works, spaces, quotes, backslashes, and `=` included, and so in `user` and `dbname`: the values are escaped, never formatted into a connection string ([#229](https://github.com/mdastpak/Crypto-Exchange/issues/229)). |
| `sslmode` | `disable` | libpq SSL mode. Release mode needs `require`, `verify-ca`, or `verify-full`; use `verify-full` where possible. |
| `max_open_conns` | `25` | Maximum open connections |
| `max_idle_conns` | `5` | Maximum idle connections |
| `conn_max_lifetime_minutes` | `5` | Maximum connection lifetime |
| `conn_max_idle_time_minutes` | `5` | Maximum idle time per connection |
| `connect_retries` | `3` | Startup connection attempts |
| `connect_retry_delay_ms` | `500` | Delay between startup attempts |
| `hosts` | `[]` | The nodes of a high-availability cluster, as `host:port`, in place of `host` and `port` ([#230](https://github.com/mdastpak/Crypto-Exchange/issues/230)). Each new connection tries them in order and takes the first that `target_session_attrs` accepts. `POSTGRES_HOSTS` takes them comma-separated. Set `host` or `hosts`, not both. |
| `target_session_attrs` | `read-write` | Which node a connection accepts: `any`, `read-write`, `read-only`, `primary`, `standby`, or `prefer-standby`, as in libpq. With `read-write` or `primary`, the pool also drops a connection whose node turns read-only, such as a demoted primary, before its next use, so it reconnects to the new primary without a restart. |
| `statement_timeout_ms` | `30000` | The longest a statement of the server may run. `-1` turns it off. |
| `lock_timeout_ms` | `5000` | The longest a statement waits for a lock. `-1` turns it off. A request whose statement hits this or `statement_timeout_ms` gets `503 database_busy` with `Retry-After: 1`, not a request that hangs. |
| `idle_in_transaction_timeout_ms` | `60000` | Ends a session that leaves a transaction open and idle this long, which would hold its locks. `-1` turns it off. |
| `migration_lock_timeout_seconds` | `300` | The longest an instance waits at startup for the migration lock, which another instance holds while it migrates. It logs the holder every 10 seconds, and then stops with an error that names it (process ID, `application_name`, client, and for how long). |
| `migrations.mode` | `startup` | When the migrations run ([#180](https://github.com/mdastpak/Crypto-Exchange/issues/180)). `startup` migrates at the start of every instance, under the migration lock. `external` never migrates in the server: `admin migrate` does, as a step of the release, and an instance refuses to start while the database misses migrations of its build, or holds a failed one. Release mode needs `external`. |
| `migrations.user`, `migrations.password` | none | The migration role, which owns the schema. Empty, the migrations use `user` and `password`, which then own everything; that suits development, and release mode refuses it. Set the password with `POSTGRES_MIGRATIONS_PASSWORD`, only where `admin migrate` runs. |

Migrations run while a PostgreSQL advisory lock is held, on connections of their own, without the statement and lock timeouts, which would stop a long migration: at the start of every instance in the `startup` mode, and in `admin migrate` in the `external` mode.

Every connection names itself in `pg_stat_activity` with `application_name`: `crypto-exchange-server/<host>` for a server instance, `crypto-exchange-admin` for `cmd/admin`, and `crypto-exchange-migrate` for the migrations.

#### Database roles

The server and the migrations use two roles ([#180](https://github.com/mdastpak/Crypto-Exchange/issues/180)), so that neither the server nor anyone who obtains its credentials can change the schema: drop the triggers that keep the audit log append-only, alter a constraint, or drop a table.

| Role | Setting | What it may do |
| --- | --- | --- |
| Migration role | `postgres.migrations.user` | Owns the database and its `public` schema, and creates every object in it. Used only by `admin migrate`. |
| Runtime role | `postgres.user` | Owns nothing. `SELECT`, `INSERT`, and `UPDATE` on the tables, `DELETE` only on `outbox_events` and `user_favorites`, only `SELECT` and `INSERT` on `audit_events`, only `SELECT` on `schema_migrations`, and `USAGE` on the schema and the sequences. No `CREATE`, `TRUNCATE`, `REFERENCES`, or `TRIGGER`. |

Create the roles once per environment, as a superuser, with passwords of their own:

```sql
CREATE ROLE exchange_owner LOGIN PASSWORD '...';
CREATE ROLE exchange_app LOGIN PASSWORD '...';
CREATE DATABASE exchange OWNER exchange_owner;
REVOKE ALL ON DATABASE exchange FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE exchange TO exchange_app;
-- In the database exchange; PostgreSQL 15 and later already do this.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
```

On a database that one role owns already, transfer it: `ALTER DATABASE exchange OWNER TO exchange_owner`, and, in the database, `REASSIGN OWNED BY <old role> TO exchange_owner`, then make the old role the runtime role or drop it.

The migrations grant the runtime role its privileges after every run, and take back any others, so a table that a migration adds is covered, and a privilege granted by hand does not last past the next release. `admin migrate status` shows the schema version and anything the runtime role could change.

**Removal marks.** The runtime role deletes rows from two tables only: `outbox_events`, whose rows are transport, deleted once published or discarded, and `user_favorites`, a preference with no value as a record ([#248](https://github.com/mdastpak/Crypto-Exchange/issues/248)). So whoever obtains its credentials, or injects a statement, can change rows, which the audit log records, but not erase users, balances, sessions, or any other record. The other removals are marks: a contact that its user removed (`user_contacts.removed_at`), a previous symbol that an administrator released (`currency_symbols.released_at` and `released_by`), and a capability override that an administrator cleared (`currency_capability_overrides.cleared_at` and `cleared_by`). A marked row stays for the record, and no reader sees it: it does not sign in, is not listed, and does not apply; the unique indexes ignore it, so its contact or symbol can be taken again. Release mode refuses a runtime role that can delete from any other table. The market data candles are the one exception, through two functions and not a privilege: `market_candles_ensure_partition` and `market_candles_drop_partitions`, which run as the migration role, create and drop only the monthly or yearly partitions of `market_candles` for its retention ([#268](https://github.com/mdastpak/Crypto-Exchange/issues/268)); they hold public prices that the jobs can fetch again.

**Releases with several instances.** In the `external` mode, migrating is a step of the release: run `admin migrate` once, as a job or an init container with the migration role's credentials, and start the new instances when it has succeeded. Running it twice, or from two places at once, is safe: the migration lock lets one migrate, and the other finds nothing to do. Instances check the version at startup and refuse a database that is behind their build. A database ahead of their build is accepted, with a warning, so the instances of the previous release keep running, and can restart, while the release rolls out; so each migration must keep working for the release before it (expand first, contract in a later release). The Docker Compose setup does the same: its `migrate` service runs `admin migrate`, and the `app` service starts once it has completed.

#### High availability

Run PostgreSQL as a primary with at least one synchronous standby, managed by Patroni, repmgr, or a managed service, and list every node in `hosts`:

```yaml
postgres:
  hosts: ["pg-1.internal:5432", "pg-2.internal:5432", "pg-3.internal:5432"]
  target_session_attrs: "read-write"
```

After a failover, new connections skip the nodes that only read and find the new primary. Connections to the old primary end when it stops, or are dropped before their next use when it stays up read-only. A request that meets the change gets `503 database_busy` and may retry. A floating address or a DNS name that follows the primary works too, with the same settings. Read replicas and PgBouncer for scale are [#169](https://github.com/mdastpak/Crypto-Exchange/issues/169).

If a migration fails, golang-migrate marks its version as dirty and the server refuses to start until the flag is cleared. Fix the cause named in the error message, then reset the version to the last successful migration with the [golang-migrate CLI](https://github.com/golang-migrate/migrate/tree/master/cmd/migrate) and start the server again:

```bash
migrate -path internal/db/migrations \
  -database "postgres://MIGRATION_USER:PASSWORD@HOST:5432/exchange?sslmode=disable" \
  force 10
```

Replace `10` with the version before the failed migration (`1` is the baseline), and connect as the migration role.

### `redis`

| Key | Default | Description |
| --- | --- | --- |
| `mode` | `standalone` | How the server reaches Redis (`REDIS_MODE`): `standalone` connects to `host` and `port`; `sentinel` asks the sentinels for the current primary and follows its failover; `cluster` connects to a Redis Cluster. See [Redis high availability](redis-high-availability.md). |
| `host`, `port` | **required** in the `standalone` mode | The one node of the `standalone` mode |
| `sentinel.master_name` | **required** in the `sentinel` mode | The name under which the sentinels monitor the primary (`REDIS_SENTINEL_MASTER_NAME`) |
| `sentinel.addresses` | **required** in the `sentinel` mode | The sentinels, as `host:port` entries (`REDIS_SENTINEL_ADDRESSES`, comma-separated). List all of them, usually three. |
| `sentinel.username`, `sentinel.password` | none | The sentinels' own credentials, when they require any (`REDIS_SENTINEL_USERNAME`, `REDIS_SENTINEL_PASSWORD`). The data nodes use `username` and `password`. |
| `cluster.addresses` | **required** in the `cluster` mode | Some nodes of the cluster, as `host:port` entries (`REDIS_CLUSTER_ADDRESSES`, comma-separated); the client learns the others from them. The cluster mode needs `db` 0. |
| `durable_writes.replicas` | `0` | How many replicas must hold a security counter before the server relies on it (`REDIS_DURABLE_WRITES_REPLICAS`): the OTP attempts and code requests, and the blacklist of logged-out tokens. Each such write is followed by `WAIT`; when fewer replicas acknowledge it in time, the request is answered with `503 database_busy` and `Retry-After`, and the code is not checked. `0` does not wait. Set it to 1 with a primary and two replicas, so that one replica may be down. |
| `durable_writes.timeout_ms` | `250` | How long such a write waits for its replicas (`REDIS_DURABLE_WRITES_TIMEOUT_MS`) |
| `username` | none | Redis ACL user (`REDIS_USERNAME`). Empty is the `default` user. Give the server a user of its own, limited to the commands and keys it needs. |
| `password` | none | Redis password. Set it with `REDIS_PASSWORD`. |
| `db` | `0` | Database index |
| `pool_size` | `10` | Connection pool size |
| `min_idle_conns` | `2` | Minimum idle connections |
| `connect_retries` | `3` | Startup connection attempts |
| `connect_retry_delay_ms` | `500` | Delay between startup attempts |
| `dial_timeout_ms` | `1000` | How long a new connection may take, name resolution included |
| `read_timeout_ms`, `write_timeout_ms` | `1000`, `1000` | How long a command may wait for Redis to answer, or to accept the command |
| `pool_timeout_ms` | `2000` | How long a command may wait for a free connection when all of them are in use |
| `max_retries` | `1` | How often a command is retried after a network error. `-1` turns retries off. |
| `currency_cache_ttl_seconds` | `300` | How long the cached list of public currencies is fresh. A change through the admin routes drops it at once, and the next read loads it from PostgreSQL. After this time, one instance refreshes the list while every instance keeps serving it, so this time bounds how long the list can stay out of date when a drop fails or a currency is changed directly in the database. The key expires after twice the time if nothing reads it. See [The shared currency list](architecture.md#the-shared-currency-list). |
| `assume_noeviction` | `false` | Says that Redis runs with `maxmemory-policy noeviction` where the server cannot read the policy, as on a managed Redis that refuses `CONFIG GET` (`REDIS_ASSUME_NOEVICTION`). Release mode otherwise reads the policy at start and refuses any other, since every other policy may drop logged-out tokens and attempt counters ([Memory and eviction](redis-high-availability.md#memory-and-eviction)). |

Redis is on the path of most requests, so these timeouts are short: while Redis cannot be reached, a request that needs it fails within a few seconds instead of waiting for the much longer defaults of the client library. The rate limiters give up even sooner, after `rate_limits.timeout_ms`.

#### `tls` of `redis` and `rabbitmq`

TLS for the connection to Redis (`redis.tls`, variables `REDIS_TLS_*`) and to RabbitMQ (`rabbitmq.tls`, variables `RABBITMQ_TLS_*`, which makes the server dial `amqps://`). The certificate of the server is always verified; there is no setting that skips it. A setting that cannot be used, such as a CA file that does not exist, stops the server at startup.

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Connect with TLS 1.2 or later (`REDIS_TLS_ENABLED`, `RABBITMQ_TLS_ENABLED`) |
| `ca_file` | none | PEM file with the certificate authorities of a private CA (`*_TLS_CA_FILE`). Without it, the system's authorities are used. |
| `server_name` | the host | The name the certificate must hold, when it differs from `host`, for example when `host` is an IP address (`*_TLS_SERVER_NAME`) |
| `cert_file`, `key_file` | none | A client certificate for mutual TLS (`*_TLS_CERT_FILE`, `*_TLS_KEY_FILE`). Set both or neither. |
| `private_network` | `false` | In release mode, accept a connection without TLS, because only a trusted private network carries it (`*_TLS_PRIVATE_NETWORK`) |

Every server instance connects with its own TLS session, so several instances behind a load balancer need nothing more than the same files.

### `rabbitmq`

| Key | Default | Description |
| --- | --- | --- |
| `host`, `port`, `username`, `password` | **required** | Connection settings. `hosts` replaces `host` and `port`. The server connects to `amqp://username:password@host:port/vhost`, with the user, the password, and the virtual host percent-encoded, so a password may hold any character, such as `@`, `/`, or `%`. Set the credentials with `RABBITMQ_USER` and `RABBITMQ_PASSWORD`. The URI holds the password and is never logged. |
| `hosts` | none | The nodes of a RabbitMQ cluster, as `host:port` entries (`RABBITMQ_HOSTS`, comma-separated), instead of `host` and `port`. The server dials them in random order, so that the instances spread over the cluster, and moves to another node when its node goes away. Every node uses the same credentials, virtual host, and `tls` settings; with TLS, each connection checks the name of the node it dials unless `tls.server_name` is set. See [RabbitMQ high availability](rabbitmq-high-availability.md). |
| `vhost` | `/` | Virtual host (`RABBITMQ_VHOST`). On a broker shared by several services, give each service a virtual host of its own. |
| `exchanges.price_updates` | none | Fan-out exchange used for currency change events |
| `exchanges.trade_events` | none | Declared at startup. Not used yet. |
| `exchanges.notifications` | none | Fan-out exchange for sign-in code jobs. The delivery worker consumes it through the `notifications.otp.quorum` queue (see [`notifications`](#notifications)). |
| `exchanges.order_events`, `exchanges.settlement` | none | Parsed, but not declared or used yet |

### `jwt`

| Key | Default | Description |
| --- | --- | --- |
| `ssl.user.private_key` | **required** | Path to the RSA private key PEM that signs user tokens, for example `"internal/ssl/user/private_key.pem"`. A relative path starts at the working directory. A list of path segments, which earlier versions required, is still accepted. |
| `ssl.user.public_key` | **required** | Path to the matching public key PEM |
| `ssl.user.retired_public_keys` | `[]` | Paths of the public keys of earlier user key pairs. Tokens they signed stay valid until they expire. See [Rotating signing keys](#rotating-signing-keys). |
| `ssl.user.next_public_keys` | `[]` | Paths of the public keys of the user key pair that will sign next. Tokens it signs are accepted before any instance signs with it, the first phase of a [rotation](#rotating-signing-keys) ([#233](https://github.com/mdastpak/Crypto-Exchange/issues/233)). |
| `ssl.admin.private_key`, `ssl.admin.public_key` | none | The key pair that signs admin tokens. Without it, admin routes reject every token, and the server logs a warning. It must differ from the user key pair. |
| `ssl.admin.retired_public_keys` | `[]` | Public keys of earlier admin key pairs |
| `ssl.admin.next_public_keys` | `[]` | Public keys of the admin key pair that will sign next |
| `issuer` | `crypto-exchange` | Issuer claim written into tokens and required on every token |
| `access_token.expiration_minutes` | **required** | Access token lifetime, at most 1440 (a day). There is no default. |
| `refresh_token.expiration_minutes` | **required** | Refresh token lifetime, and the cookie `Max-Age`. It must be at least the access token lifetime. |
| `sessions.max_lifetime_minutes` | `43200` | The absolute lifetime of a session, 30 days by default ([#144](https://github.com/mdastpak/Crypto-Exchange/issues/144)). A refresh never extends a session past its sign-in plus this; then the refresh answers `401` and the session's access tokens are refused, and the user signs in again. At least `refresh_token.expiration_minutes`, or the server does not start. Every instance checks the age of a session, so a lower value applies to the existing sessions at once. |
| `sessions.max_per_user` | `5` | From 1 to 50. The most active sessions one user may have. A sign-in past it is refused with `409 session_limit_reached` until the user ends a session; see [Session limit](api.md#session-limit). |
| `refresh_token.reuse_grace_seconds` | `10` | From 1 to 60. How long after a refresh the refresh token that it replaced still gets a new access token, for tabs that refresh at the same moment, instead of revoking the session as a reuse. See [`POST /public/auth/refresh`](api.md#post-publicauthrefresh). |

Keys must be RSA keys of at least 2048 bits, and a public key must belong to its private key. Tokens name their signing key in the `kid` header, which is derived from a SHA-256 hash of the public key, so key IDs need no configuration. The server refuses to start if a key is invalid or shared between the roles.

#### Rotating signing keys

A rotation has two phases, each a rolling restart, so that no instance ever rejects a token that another instance signed ([#233](https://github.com/mdastpak/Crypto-Exchange/issues/233)):

1. Generate a new key pair for the role.
2. **Phase 1: accept the new key everywhere.** Add the new public key to `next_public_keys`, and restart every instance. Instances still sign with the old key; restarted ones also accept the new key, which nobody signs with yet.
3. **Phase 2: sign with the new key.** Once every instance runs phase 1, point `private_key` and `public_key` at the new pair, move the old public key to `retired_public_keys`, empty `next_public_keys`, and restart every instance again. Restarted instances sign with the new key, which the others already accept; every instance still accepts the old key.
4. After `refresh_token.expiration_minutes` (or `access_token.expiration_minutes` for admin keys, which have no refresh tokens), remove the old key from `retired_public_keys`.

Skipping phase 1 signs users out at random during the restart: an instance that has not restarted rejects every token that a restarted one signed.

### `otp`

| Key | Default | Description |
| --- | --- | --- |
| `auth.length` | `6` | Number of digits, from 4 to 10 |
| `auth.ttl_seconds` | `60` | Lifetime of a code and of its sign-in session |
| `auth.retry_limit` | `3` | Verification attempts per code. After the last failed attempt, the code is erased and further attempts are refused until the session expires. |
| `auth.contact_requests_per_hour` | `5` | Codes issued to one email address or mobile number per hour, for one client. A client is its address, with IPv6 grouped by `rate_limits.ipv6_prefix_length`. |
| `auth.contact_attempts_per_hour` | `10` | Verification attempts for one contact per hour, across all of its codes, from the client that requested them, so that requesting a new code does not bring new attempts. A successful sign-in resets the count. It must be at least `retry_limit`. Because the count is per client, a stranger who knows a contact and fails its codes locks out only the stranger's own client, not the contact's owner ([#187](https://github.com/mdastpak/Crypto-Exchange/issues/187)). |
| `auth.contact_requests_total_per_hour` | `20` | Codes issued to one contact per hour from every client together, which bounds the codes, and the SMS, that strangers can send to it. A client that signed in with the contact in the last 30 days is exempt, so strangers who use up the total do not lock out its owner on the owner's usual network. At least `contact_requests_per_hour`; the default is never below it. |
| `auth.dev_log_codes` | `false` | Development only. Writes each sign-in code to the log, with a masked contact, instead of delivering it through [`notifications`](#notifications), so that sign-in can be tried locally without an email or SMS provider. The server refuses to start with `true` in release mode (`server.mode: release`). |
| `auth.name` | none | Parsed, but not used yet |

The server refuses to start when a value is out of range or the secret is shorter than 32 bytes.

### `notifications`

Sign-in codes are published to the `rabbitmq.exchanges.notifications` exchange and delivered by a worker in the server process. The worker sends codes for email addresses by SMTP and codes for mobile numbers by SMS. A channel without configuration is disabled, and sign-in with that contact type is refused with `400`. With no channel at all, sign-in is unavailable unless `otp.auth.dev_log_codes` is enabled for development.

| Key | Default | Description |
| --- | --- | --- |
| `email.host` | none | SMTP server. Empty disables email. |
| `email.port` | `587` | SMTP port |
| `email.username`, `email.password` | none | SMTP credentials, sent with `AUTH PLAIN`. Leave both empty for a relay without authentication. `SMTP_PASSWORD` overrides the password. |
| `email.from` | **required** with `email.host` | Sender address, optionally with a display name, for example `Exchange <no-reply@example.com>` |
| `email.implicit_tls` | `false` | Connect with TLS from the start, usually on port `465`. Otherwise the connection is upgraded with `STARTTLS`. Codes and credentials are only sent over TLS; a server without `STARTTLS` is refused unless it runs on the local machine. |
| `email.timeout_seconds` | `10` | Limit for one SMTP session |
| `email.otp_subject`, `email.otp_body` | An English subject and body | [Go templates](https://pkg.go.dev/text/template) for the email. They can use `{{.Code}}` and `{{.TTLSeconds}}`, and can be written in any language. The server refuses to start if a template is invalid or the subject spans several lines. |
| `sms.providers` | none | The SMS providers, `kavenegar` and `smsir`, in the order that messages try them ([#371](https://github.com/mdastpak/Crypto-Exchange/issues/371)). See [SMS providers](#sms-providers). Empty disables SMS. |
| `sms.provider` | none | One provider, as before `sms.providers`, which takes its place. Set one of the two. |
| `sms.kavenegar.api_key` | **required** with the provider | Kavenegar API key. `KAVENEGAR_API_KEY` overrides it. |
| `sms.kavenegar.otp_template` | **required** with the provider | A verify template approved in the Kavenegar panel. The code fills its `%token` placeholder, so the panel defines the text and language of the message. |
| `email.withdrawal_subject`, `email.withdrawal_body` | An English subject and body | The templates of the codes that [confirm a withdrawal](api.md#withdrawal-confirmations) ([#161](https://github.com/mdastpak/Crypto-Exchange/issues/161)). They can use `{{.Code}}`, `{{.TTLSeconds}}`, `{{.Details}}`, what the code confirms, such as `100 USDT to TR7NHq...gjLj6t`, and `{{.DenyLink}}`, its ["this was not me" link](api.md#this-was-not-me-links) ([#374](https://github.com/mdastpak/Crypto-Exchange/issues/374)), which a body that does not show it gets at its end. A withdrawal code never goes out with the sign-in text, so that it cannot pass for a sign-in code. |
| `email.denied_subject`, `email.denied_body` | An English subject and body | The templates of the notice that a ["this was not me" link](api.md#this-was-not-me-links) was used ([#374](https://github.com/mdastpak/Crypto-Exchange/issues/374)). They can use `{{.Details}}`, what the denied code was for, `{{.Cancelled}}` and `{{.InProgress}}`, the withdrawals cancelled and those being paid already, and `{{.HoldHours}}`, the length of the security hold. The notice has no link. |
| `email.html_templates` | `en` | The HTML part of each email, sent beside the text as `multipart/alternative`, so that a client without HTML shows the text. `en` and `fa` are the templates in `config/email/` (English, left to right; Persian, right to left), `none` sends text only, and a directory must hold `otp.html`, `withdrawal.html`, `anti_phishing_reminder.html`, `denied.html`, and `delisting_notice.html`. They are Go [html/template](https://pkg.go.dev/html/template) templates, which escape what they print. They can use `{{.Code}}`, `{{.TTLSeconds}}`, `{{.Sender}}`, the name of `email.from`, and `{{.AntiPhishingCode}}`, which each must show ([#375](https://github.com/mdastpak/Crypto-Exchange/issues/375)). The withdrawal one can also use `{{.Amount}}`, `{{.Destination}}`, `{{.Details}}`, `{{.DenyLink}}`, which it must show ([#374](https://github.com/mdastpak/Crypto-Exchange/issues/374)), and `{{.Fee}}`, the network fee charged on top of the amount, which it must show too ([#460](https://github.com/mdastpak/Crypto-Exchange/issues/460)); the reminder `{{.Uses}}` and `{{.AgeDays}}`; the notice of a denial the fields of `email.denied_body`; and the notices of a delisting those of `email.delisting_notice_body`. A template that fails, or that does not show the anti-phishing code, the link, or the fee, stops the server at startup. A text template of a withdrawal that does not show the fee gets it on a line of its own. |
| `email.delisting_notice_subject`, `email.delisting_notice_body` | An English subject and body | The templates of the [notices of a delisting](api.md#delisting-notices) ([#216](https://github.com/mdastpak/Crypto-Exchange/issues/216)). They can use `{{.Currency}}`, the symbol; `{{.Stage}}`, the lifecycle state reached, or `reminder` or `cancelled`; `{{.Deadline}}` (`2006-01-02 15:04 UTC`) and `{{.DaysLeft}}`, when the currency is frozen, empty once it is; `{{.Holder}}`, whether the user holds it; and `{{.Settlement}}` (`convert` or `claim`), `{{.SettlementCurrency}}`, and `{{.ClaimDays}}`. Each stage renders at startup. The notice has no link. |
| `email.anti_phishing_reminder_subject`, `email.anti_phishing_reminder_body` | An English subject and body | The templates of the [reminder to change the anti-phishing code](api.md#anti-phishing-code) ([#375](https://github.com/mdastpak/Crypto-Exchange/issues/375)). They can use `{{.AntiPhishingCode}}`, `{{.Uses}}`, the emails that have shown it, and `{{.AgeDays}}`, its age in days. Every text template that does not show `{{.AntiPhishingCode}}` gets it on its first line for a user who has one. |
| `sms.kavenegar.withdrawal_template` | none | The verify template of the codes that confirm a withdrawal: `%token` receives the code, `%token10` what it confirms, in a compact form that fits Kavenegar's limit of five spaces: `100 USDT to TR7NHq...gjLj6t (fee:1 USDT)`, the destination without spaces, the fee left out when there is none ([#459](https://github.com/mdastpak/Crypto-Exchange/issues/459)), and `%token2`, while `security.deny_links.base_url` is set, the token of its ["this was not me" link](api.md#this-was-not-me-links), which the template places after the start of the link. Without it, withdrawals are not confirmed by SMS: the method is not offered, and a withdrawal code is never sent with the sign-in template. Every token is checked against Kavenegar's documented limits before it is sent: no space in `%token`, `%token2`, and `%token3`, at most five in `%token10` and eight in `%token20`, at most 100 characters, and no line break. A message that breaks one is refused as a permanent error, with its reason in the log, instead of failing at Kavenegar. |
| `sms.kavenegar.anti_phishing_reminder_template` | none | The verify template of the reminder to change the anti-phishing code: `%token` receives the number of emails that have shown it, never the code. Without it, the reminder goes by email only. |
| `sms.kavenegar.delisting_notice_template` | none | The verify template of the [notices of a delisting](api.md#delisting-notices) to the users who hold the currency: `%token` receives its symbol, and `%token2` the date it is frozen, as `2006-01-02` (`-` once it is). The text is the template's, so word it for every stage, such as "XYZ is being delisted; withdraw or sell it before 2026-12-01". Without it, the notices go by email only. |
| `sms.kavenegar.base_url` | `https://api.kavenegar.com` | API base URL. Codes are sent with the [verify lookup](https://kavenegar.com/rest.html) method. |
| `sms.kavenegar.timeout_seconds` | `10` | Limit for one API request |
| `sms.smsir.api_key` | **required** with the provider | The key of the sms.ir API. `SMSIR_API_KEY` overrides it. A sandbox key sends nothing and records nothing, so its messages have no delivery report. |
| `sms.smsir.otp_template_id` | **required** with the provider | A quick-send (verify) template of the sms.ir panel with `#CODE#`. |
| `sms.smsir.withdrawal_template_id` | none | The template of the codes that confirm a withdrawal, with `#CODE#`, `#AMOUNT#` (such as `100 USDT`), `#DEST#` (the destination masked), `#FEE#` (the network fee, such as `1 USDT`; [#460](https://github.com/mdastpak/Crypto-Exchange/issues/460)), and, while `security.deny_links.base_url` is set, `#DENY#`, the token of its ["this was not me" link](api.md#this-was-not-me-links), after the start of the link. Update the template before setting `base_url`. Each value is at most 25 characters. Without it, withdrawal codes go through the other providers. |
| `sms.smsir.anti_phishing_reminder_template_id` | none | The template of the reminder to change the anti-phishing code, with `#COUNT#`, the emails that have shown it, never the code. |
| `sms.smsir.delisting_notice_template_id` | none | The template of the notices of a delisting to the holders, with `#CURRENCY#`, the symbol, and `#DATE#`, the date of the freeze. |
| `sms.smsir.base_url` | `https://api.sms.ir` | API base URL. Messages are sent with `POST /v1/send/verify`, and their reports read with `GET /v1/send/{messageId}`. |
| `sms.smsir.timeout_seconds` | `10` | Limit for one API request |
| `sms.failover.breaker_failures`, `sms.failover.breaker_seconds` | `3`, `60` | In the auto mode, a provider that fails this many times in a row, on any instance, is skipped for this long. |
| `sms.failover.min_delivery_percent`, `sms.failover.min_samples` | `50`, `20` | In the auto mode, a provider whose share of delivered messages in the last 15 minutes, of at least `min_samples` delivery reports, is below `min_delivery_percent` goes behind the others. A negative percent turns this off. |
| `sms.delivery_reports.enabled` | `true` | Check that each message reached the phone. |
| `sms.delivery_reports.resend_failed` | `true` | Send a message that did not reach the phone again, once, through the next provider, while its code is valid. |
| `worker.concurrency` | `4` | Codes delivered in parallel by each server instance |
| `worker.max_attempts` | `3` | Delivery attempts per code. Temporary failures, such as timeouts or SMTP `4xx` replies, are retried with exponential backoff starting at one second. Permanent failures, such as an unknown recipient or invalid credentials, are not retried. Delivery also stops once the code expires. |

The worker declares this RabbitMQ topology at startup:

| Name | Type | Purpose |
| --- | --- | --- |
| `notifications.otp.quorum` | Quorum queue bound to the notifications exchange | Pending sign-in code jobs. The queue is replicated to a majority of the nodes of a cluster, so it keeps working, and keeps its jobs, while any one of three nodes is down. Jobs expire with the code (`otp.auth.ttl_seconds`), so a code that waits too long is dropped by the broker. The queue hands out a job at most ten times, so that a job that crashes its worker cannot circle forever. Several server instances share the queue; a job that the broker hands out again, because its worker stopped before acknowledging it, is not sent twice (the worker records delivered jobs in Redis until shortly after they expire). |
| `notifications.dead-letter` | Durable fan-out exchange | Receives a record of every code that could not be delivered |
| `notifications.otp.dead-letter.quorum` | Quorum queue bound to `notifications.dead-letter` | Keeps those records for seven days. A record holds the contact type, the masked contact, the reason, the number of attempts, and the last error, but never the code or the raw contact. Its depth is a direct measure of delivery failures. |

Failed attempts and abandoned codes are also logged with the masked contact. Delivery metrics are part of [#50](https://github.com/mdastpak/Crypto-Exchange/issues/50).

#### SMS providers

SMS goes through Kavenegar, sms.ir, or both ([#371](https://github.com/mdastpak/Crypto-Exchange/issues/371)). With both, a message goes through the first provider of the effective order. It moves on to the next only when that provider fails to take it: a network error, a timeout, HTTP `5xx` or `429`, or a refusal of the key, the account, the credit, the template, or the line. A refusal of the message itself, such as an invalid or blacklisted number, is not tried elsewhere. When every provider failed, the worker retries the message until its code expires, unless every failure was one that retrying cannot fix. A provider without the template of a kind of message, such as withdrawal codes, is passed over for those messages. SMS is offered for withdrawals, and for the anti-phishing reminder, only when a provider has their template.

**Delivery reports.** The providers accept a message before it reaches the phone. With `delivery_reports.enabled`, each instance checks the messages it sent at 5, 15, 30, 60, 120, and 300 seconds, through the report APIs of the providers (Kavenegar `sms/status.json`, sms.ir `GET /v1/send/{messageId}`). It sorts them into delivered, failed (refused by the carrier, not delivered, blocked, or blacklisted), or still pending. A message that the provider does not report yet, which it may not have recorded so soon, is checked again until the last check. A message that failed while its code is valid goes again, once, through the next provider, with the same code. The code stays in the memory of the instance that sent it and never reaches a store, so an instance that stops lets go of the messages it was checking. Neither provider documents a webhook for the reports, so they are read, not pushed.

**Automatic and manual switch.** Administrators choose the mode at [`PUT /admin/notifications/sms`](api.md#sms-providers):

- **`auto`** (the default) follows `sms.providers` and moves a provider behind the others while its breaker is open (`failover.breaker_failures` failures in a row, on any instance, for `failover.breaker_seconds`), or while its share of delivered messages in the last 15 minutes is below `failover.min_delivery_percent`.
- **`manual`** sends through an order the administrator sets, as it is: a failure still moves on to the next in the list, and a list of one is no failover. A message for which a later change of this configuration left none of its providers with a template goes through the configured order instead.

The health of the providers and their breakers are in Redis, shared by the instances, and in each instance's memory while Redis is away. The mode is in the database, sealed, and every instance applies a change within five seconds. Metrics: `notification_sms_sends_total`, `notification_sms_fallbacks_total`, and `notification_sms_delivery_reports_total` ([observability](observability.md)).

### `admin`

| Key | Default | Description |
| --- | --- | --- |
| `sign_in_min_response_ms` | `400` | The least time, from 1 to 5000 ms, that an answer to `POST /admin/auth` takes once the address is valid, so that its duration does not tell an administrator's address from an unknown one. It must be longer than the work for an administrator, which includes the confirm of the broker for the email; check the latency of that route in production and raise the setting if it comes close. |
| `step_up_minutes` | `5` | From 1 to 30. How long a sign-in or a fresh authenticator code (`POST /admin/step-up`) lets a session use the [sensitive admin routes](api.md#post-adminstep-up) ([#308](https://github.com/mdastpak/Crypto-Exchange/issues/308)). |
| `sessions.max_per_admin` | `2` | From 1 to 10. How many sessions an administrator has at once ([#308](https://github.com/mdastpak/Crypto-Exchange/issues/308)). A sign-in past it ends the oldest ones. Each admin token belongs to a session in PostgreSQL, which a logout, `DELETE /admin/sessions/{id}`, or `admin end-sessions` ends on every instance at once. |
| `allowed_cidrs` | `[]` | CIDR ranges or addresses whose clients may call the [admin routes](#where-the-admin-routes-are-served), sign-in included ([#308](https://github.com/mdastpak/Crypto-Exchange/issues/308)), such as `[10.20.0.0/16]` for a VPN. Any other client gets `403 admin_network_denied` before its token or request is read. The client address is the one `server.trusted_proxies` resolves, so behind a proxy list the proxies there, or every client has the address of the proxy. Empty allows every address. An invalid entry stops the server at startup. |

#### Where the admin routes are served

The admin routes can lock the platform, restrict users, and re-seal rows, so a production release keeps them off the public internet ([#308](https://github.com/mdastpak/Crypto-Exchange/issues/308)). Three ways, which can be combined:

- **A private address.** `server.admin_listen_addr` binds the admin routes to an interface of a private network, reached through a VPN or a zero-trust proxy. The public address then answers them with `404`. Every instance has its own admin address; an internal load balancer in front of them uses `/system/ready` on that address.
- **Allowed networks.** `admin.allowed_cidrs` refuses every client outside the listed ranges. It works on either address, and suits a single address behind a proxy that passes the client address on.
- **At the proxy.** The reverse proxy or ingress refuses `/api/v1/admin/` from the internet. The server cannot check this one.

In release mode, a server with neither of the two settings logs a warning at start. Neither replaces the sign-in: the email code, the authenticator, the sessions, and the step-up apply as before.

The authenticator (TOTP) secrets of administrators are sealed with a `field-enc` data key, so admin sign-in needs [`keys.provider`](#keys); without it, admin sign-in is disabled. The server and the `cmd/admin` command must use the same `keys` settings. Authenticator apps show `exchange.name` as the issuer of the account. Each sealed secret is bound to its administrator's ID, so it cannot be copied to another user row.

Writing to the database is not enough to create an administrator: changing `users.role` to `admin` does not enable admin sign-in without a secret sealed with a data key, and a data key is unwrapped only by the key management service, which logs it.

### `contacts`

| Key | Default | Description |
| --- | --- | --- |
| `new_contact_cooldown_hours` | `72` | From 1 to 720. How long a newly added or replaced email or mobile cannot prove the replacement or removal of an older contact of the account ([#250](https://github.com/mdastpak/Crypto-Exchange/issues/250)). Such a change is refused with `403 contact_too_new` until then; a contact can always be replaced or removed with its own code. See [Contacts](api.md#contacts). Every instance compares with the database clock, so they all decide the same way. |

### `security`

| Key | Default | Description |
| --- | --- | --- |
| `change_hold_hours` | `24` | From 1 to 720. How long the operations that a second factor protects are held after a security change of a user: adding, replacing, or removing an email address or mobile number, and later a change of the second factor ([#251](https://github.com/mdastpak/Crypto-Exchange/issues/251)). Withdrawals then answer `403 security_hold` with `info.until`. A change extends the hold and never shortens it. Contact changes are not held. The hold is stored in the user's row, so it applies on every instance at once; a new value applies to holds that start after it. See [Security hold](api.md#security-hold). |
| `deny_links.base_url` | none | The start of the ["this was not me" links](api.md#this-was-not-me-links) that the messages of withdrawal codes carry ([#374](https://github.com/mdastpak/Crypto-Exchange/issues/374)), such as `https://ex.ir/d/`; a token of 12 letters and digits completes each. It is a page of the exchange's own site, over `https` and ending with `/`, that asks the user and posts the token to `POST /public/deny/{token}`. A short domain of the exchange's own keeps the SMS short; tell users which domains are the exchange's. The SMS templates hold the same start, with the token as a parameter, so update them first. Empty sends no links; the links already sent still work. |
| `deny_links.ttl_hours` | `24` | From 1 to 168. How long a link can be used. |
| `password.min_length` | `10` | From 8 to 64. The least length, in characters, of a new [account password](api.md#account-password) ([#307](https://github.com/mdastpak/Crypto-Exchange/issues/307)). |
| `password.max_failures` | `5` | From 1 to 20. How many wrong passwords in a row lock the password of an account. The count is in PostgreSQL, so every instance shares it. |
| `password.lock_minutes` | `15` | From 1 to 1440. How long a locked password is not checked. |
| `second_factor.mode` | `required_for_funds` | `required_for_funds`: a user must set a second factor, the account password, before deposits and withdrawals ([#307](https://github.com/mdastpak/Crypto-Exchange/issues/307)). `optional`: users without one are not asked. Either way, a user who has one must prove it for the [operations it protects](api.md#second-factor-and-step-up). |
| `passkeys.rp_id` | empty | The relying party ID of the [passkeys](api.md#passkeys) of users ([#307](https://github.com/mdastpak/Crypto-Exchange/issues/307)): the domain they are bound to, such as `example.com`, in lower case, without a scheme or a port. Empty turns passkeys off. Changing it makes every passkey unusable. |
| `passkeys.rp_name` | `exchange.name` | The name of the exchange in the passkey prompt. |
| `passkeys.origins` | empty | **Required** with `rp_id`. The origins of the clients that may use the passkeys, such as `https://app.example.com`. Each host is `rp_id` or a subdomain of it, over HTTPS; `http://localhost` is accepted outside the release mode. |
| `recovery.mode` | `standard` | How a user without the password and the recovery codes [recovers the account](api.md#account-recovery) ([#307](https://github.com/mdastpak/Crypto-Exchange/issues/307)). `standard`: every verified contact is proved with a code, then the wait. `strict`: an account with a verified national ID also passes `recovery.steps`. |
| `recovery.wait_hours` | `72` | From 1 to 720. How long a proved recovery waits before it can set a new password. The owner cancels it meanwhile by proving the password. |
| `recovery.steps` | both | The identity steps of the strict mode: `national_id`, the owner sends the national ID again, and `mobile_ownership`, the provider confirms that a proved mobile number belongs to it, which needs `identity.mobile_ownership.provider`. Empty means both. |
| `second_factor.step_up_minutes` | `5` | From 1 to 60. How long a sign-in with the second factor, or `POST /user/step-up`, lets a session run those operations. |

### `legal`

The legal documents that users accept, and who may sign up ([#316](https://github.com/mdastpak/Crypto-Exchange/issues/316)). See [Sign-up and the legal documents](api.md#sign-up-and-the-legal-documents).

| Setting | Default | Notes |
| --- | --- | --- |
| `documents` | empty | The required documents: a list of `kind` (lower-case letters, digits, and underscores, such as `terms`), `version` (up to 32 letters, digits, dots, dashes, and underscores), and an optional `url` where the client shows the document. An account is created only with an acceptance of the current version of each, and changing a version closes the changes of every user until they accept it. Empty asks nothing. The texts differ by region, so each release lists its own. |
| `signup.blocked_countries` | empty | The ISO 3166-1 alpha-2 codes, in upper case, of the countries whose visitors cannot create an account. It needs [`geoip`](#geoip); a request whose country is not known is not refused. |

### `identity`

The mobile ownership check ([#253](https://github.com/mdastpak/Crypto-Exchange/issues/253)) asks a KYC provider whether an Iranian mobile number belongs to a national ID, as the Shahkar service of the Communications Regulatory Authority answers it. See [Mobile ownership](api.md#mobile-ownership).

| Key | Default | Description |
| --- | --- | --- |
| `mobile_ownership.provider` | `none` | `none`, `stub`, or `jibit`. With `none`, a user who has a verified national ID cannot add or replace a mobile number (`503 identity_unavailable`), since it cannot be checked; users without one are not affected. `stub` matches every number, for development; release mode refuses it. |
| `mobile_ownership.endpoint` | `https://napi.jibit.ir/ide` for `jibit` | The base URL of the provider's API, `https` only. |
| `mobile_ownership.api_key`, `mobile_ownership.secret_key` | none | The provider's credentials, required for `jibit`. Set them with `IDENTITY_MOBILE_OWNERSHIP_API_KEY` and `IDENTITY_MOBILE_OWNERSHIP_SECRET_KEY`. |
| `mobile_ownership.timeout_seconds` | `10` | From 1 to 60. How long one check may take, with its retries. A check that does not finish changes nothing and answers `503 identity_unavailable`. |
| `mobile_ownership.recheck_days` | `30` | From 1 to 365. How long a successful check of a number counts before a sign-in with it checks it again ([#252](https://github.com/mdastpak/Crypto-Exchange/issues/252)). |
| `bank_ownership.provider` | `none` | `none`, `stub`, or `jibit` ([#158](https://github.com/mdastpak/Crypto-Exchange/issues/158)). It checks that a card, an IBAN, or a bank account belongs to the user's verified national ID and date of birth before it joins the [withdrawal destinations](api.md#withdrawal-destinations) ([#160](https://github.com/mdastpak/Crypto-Exchange/issues/160)), and the national ID with its date of birth when the user [verifies their identity](api.md#identity). With `none`, cards, IBANs, and accounts cannot be added (`503 ownership_check_unavailable`) and identities cannot be checked (`503 identity_unavailable`); crypto addresses are not affected. `stub` matches every number and national ID, for development; release mode refuses it. `jibit` uses the endpoint and the credentials of `mobile_ownership`, which must be `jibit` too: one Jibit account. It checks cards and IBANs, not bank account numbers. The client follows the documented shape of Jibit's Identicator API (the matching service, with the date of birth in the Persian calendar); check it against the contracted version and its sandbox before production. |
| `bank_ownership.timeout_seconds` | `10` | From 1 to 60. How long one check may take. When the provider cannot answer, a card or an IBAN is added pending and an identity check stays pending: each instance asks again every minute, waiting from a minute to an hour between attempts, and approves nothing on a failure. |

### `favorites`

| Key | Default | Description |
| --- | --- | --- |
| `max_per_user` | `100` | From 1 to 1000. The most favorite currencies and pairs that one user may have, together. An add past it is refused with `409 favorites_limit_reached`; see [Favorites](api.md#favorites). |

### `geoip`

The country of each client ([#284](https://github.com/mdastpak/Crypto-Exchange/issues/284)), for the site of their country ([#285](https://github.com/mdastpak/Crypto-Exchange/issues/285)). [`docs/geoip.md`](geoip.md) describes the sources, how to get and update a database, and the licences. Off by default: then no request has a country.

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Finds the country of clients. Needs `header`, `database_path`, or both. |
| `header` | empty | The request header in which a CDN or load balancer in front of the server sends the country, such as `CF-IPCountry` (Cloudflare) or `CloudFront-Viewer-Country`. It is trusted only when the request comes from one of `server.trusted_proxies`, so it needs them; from anyone else it is ignored. It comes before the database. |
| `database_path` | empty | A MaxMind-format country or city database (`.mmdb`), such as GeoLite2-Country, GeoIP2-Country, or DB-IP Lite Country. It is read into memory at start; in release mode a file that does not load stops the server, otherwise the server starts without it. |
| `reload_interval_seconds` | `300` | From 10 to 86400. How often each instance checks the file and loads a new version without a restart. A new file that does not load keeps the loaded one. |
| `max_age_days` | `45` | From 1 to 365. The age of the database, by its build date, after which `/system/ready` reports `geoip` as failing and the status `degraded`. The instance stays ready. |
| `overrides` | `{}` | Addresses or networks mapped to countries, such as `{"192.168.0.0/16": "IR"}`, to try the flow locally. They come before the other sources. Release mode refuses them. |

### `i18n`

The languages of the product ([#283](https://github.com/mdastpak/Crypto-Exchange/issues/283)); [`docs/i18n.md`](i18n.md) describes how the locale of a request is chosen and how frontends lay out right-to-left languages.

| Key | Default | Description |
| --- | --- | --- |
| `locales` | `[en, fa]` | The supported locales, as BCP 47 tags such as `fa` or `en-GB`, in the order a language switcher lists them. Each is listed once, and `en` is required: it is the language of every message that has no translation. The names and the direction (RTL or LTR) of each come from its language, so `fa`, `ar`, `he`, `ur`, and `ckb` are RTL. A locale without a catalog in `internal/i18n/catalogs` is offered, but the API's messages stay in English for it. A release outside Iran may list only the languages of its markets. |
| `default_locale` | `en` | One of `locales`. The locale of a request that names no supported locale, in its query, headers, or cookie. |

### `sites`

The sites of the product: the domain of each, the countries it serves, and its locales ([#285](https://github.com/mdastpak/Crypto-Exchange/issues/285)). A visitor is offered the site of their country (from [`geoip`](#geoip)) in their language, or the default site; [`docs/i18n.md`](i18n.md#sites-and-redirects) describes the rules. Empty means one site and no redirects.

| Key | Default | Description |
| --- | --- | --- |
| `default` | **required** with sites | The `id` of the site of visitors whose country no site serves, or is not known: usually the global site. |
| `scheme` | `https` | The scheme of the sites' URLs. `http` only for development; release mode refuses it. |
| `list` | `[]` | The sites, in the order of a site switcher. Each has the keys below. |
| `list[].id` | **required** | 1 to 32 lower-case letters, digits, and hyphens, such as `global` or `ir`. The `site` cookie names it. |
| `list[].domain` | **required** | The canonical host of the site, such as `example.ir`, with an optional port for development. Redirects only ever go to these domains. |
| `list[].aliases` | `[]` | Other hosts of the site, such as `www.example.ir`, recognised as it. No two sites share a host. |
| `list[].countries` | `[]` | ISO 3166-1 alpha-2 codes of the countries whose visitors belong to it. A country belongs to one site at most; a site with none serves only visitors who pick it, or every other country when it is the default. |
| `list[].locales` | **required** | Codes of [`i18n.locales`](#i18n); the first is the site's default, which a visitor gets when they ask for no locale it offers. |
| `list[].enforce` | `false` | Keeps the visitors of its countries on it, even when they picked another site or a locale elsewhere, for a legal requirement. Needs `countries`. |

Every domain and alias of every site is also allowed by CORS and by the WebSocket, in addition to `server.cors.allowed_origins` and `websocket.allowed_origins`. A release for users outside Iran lists no Iranian site: an `international` release refuses to start while a site serves `IR` ([region of a release](#region-of-a-release), [#272](https://github.com/mdastpak/Crypto-Exchange/issues/272)). Visitors from Iran then get the default site, by the usual rules.

```yaml
sites:
  default: global
  list:
    - {id: global, domain: example.com, aliases: [www.example.com], locales: [en]}
    - {id: ir, domain: example.ir, aliases: [www.example.ir], countries: [IR], locales: [fa, en]}
```

### `assets`

The asset registry: the currencies, how each moves on its networks, and the markets ([#309](https://github.com/mdastpak/Crypto-Exchange/issues/309), [#57](https://github.com/mdastpak/Crypto-Exchange/issues/57)). See [the asset registry](architecture.md#the-asset-registry).

| Key | Default | Description |
| --- | --- | --- |
| `registry_path` | none | The registry file that `admin assets import` and `auto_sync` read. Empty is the registry built into the release, `config/assets.yaml` of its source, which a container has no copy of. A path that does not exist is an error, never the built-in registry. |
| `auto_sync` | `false` | At startup, adds what the registry has and the database lacks: currencies, their networks, and markets. It never changes one that exists, so a restart does not undo what administrators changed, such as a network they closed. To apply a change of the file to what exists, run `admin assets import`. An entry it cannot add, such as a currency whose symbol a deleted currency holds, is logged and left out. A registry that cannot be read or fails its checks keeps the server from starting. Every instance runs it under one lock, and the later ones find nothing to add. `config.example.yaml` turns it on. |

### `delisting`

| Key | Default | Description |
| --- | --- | --- |
| `interval_seconds` | `30` | From 1 to 3600. How often the scheduler of each instance applies the steps of [delistings](api.md#delistings) and the phases of [currency migrations](api.md#currency-migrations) that are due, so a step applies at most this late. Every instance runs it; each step is applied once. |
| `notices.enabled` | `true` | Sends the [notices of delistings](api.md#delisting-notices) ([#216](https://github.com/mdastpak/Crypto-Exchange/issues/216)): each stage to every user by email, and to the users who hold the currency also by SMS, with a template for it. `DELISTING_NOTICES_ENABLED` overrides it. |
| `notices.reminder_days` | `[30, 14, 7, 3, 1]` | The days before the freeze that the holders are reminded on, each from 1 to 365; `[]` is none. A reminder whose day came before the delisting was scheduled, or before its first notice, is left out. |

### `market_data`

[`cmd/market-worker`](market-data.md), which collects the global market data catalog ([#262](https://github.com/mdastpak/Crypto-Exchange/issues/262)). The server reads only `api` and the quality rules of `tickers` (`stale_after_seconds`, `outlier_percent`, `min_venues`), for the [public routes](market-data.md#public-api); give the server and the worker the same values.

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Runs the jobs of the worker. A worker that is not enabled only answers its health probes, so that it can be deployed before it is switched on. |
| `mode` | `dry_run` | `dry_run` or `live`. In `dry_run`, the jobs collect and check what they would write, and record only their runs; in `live`, they write. Try a new source or job in `dry_run` first. |
| `health_addr` | `:8081` | The address of the worker's `/system/live` and `/system/ready`. |
| `poll_seconds` | `5` | From 1 to 300. How often each worker looks for due jobs. |
| `lease_seconds` | `60` | From 10 to 3600. How long a worker holds a job without renewing it, which it does every third of this time: how soon another worker takes over the job of a worker that died. |
| `max_concurrent_jobs` | `4` | From 1 to 64. The runs of one worker at once. |
| `retry_base_seconds` | `30` | From 1 to 3600. The wait after a failed run. It doubles with each further failure in a row, up to the interval of the job, with a jitter of ±20 %. |
| `egress.default` | `direct` | How this node reaches the sources: `direct` (it reaches the internet itself), `proxy` (through `egress.proxy_url`), or `none` (it calls no source unless the source sets its own route). Each node sets its own; see [Egress per node](market-data.md#egress-per-node). |
| `egress.proxy_url` | | The proxy of the `proxy` route: `http://`, `https://`, or `socks5://`, with credentials if needed. Set it with `MARKET_DATA_PROXY_URL`; it is never logged. Required when an enabled source goes through the proxy. |
| `sources.<name>.enabled` | `false` | Whether this node calls the source. A source that is not listed is not called. |
| `sources.<name>.egress` | | Overrides `egress.default` for the source: `direct`, `proxy`, or `none`. |
| `sources.<name>.base_url` | | Overrides the API address of the source, such as the address of a paid plan; `https://` only. |
| `sources.<name>.api_key` | | The key of the source's plan. Set it in the environment (`MARKET_DATA_COINGECKO_API_KEY`, `MARKET_DATA_COINMARKETCAP_API_KEY`). Required for CoinMarketCap, on every plan. |
| `sources.<name>.requests_per_minute`, `monthly_requests` | `0` | The limits of the source's plan, counted across every node in PostgreSQL; `0` is no limit of that kind. |
| `sources.<name>.timeout_seconds` | `20` | From 1 to 120. Bounds one request to the source. |
| `catalog.priority` | `[coingecko, coinmarketcap]` | The catalog sources, primary first: the primary writes the fields of the assets it knows, the others link to them. Put CoinMarketCap first when CoinGecko is not enabled on any node. See [Catalog](market-data.md#catalog). |
| `catalog.coverage` | `list` | `list` (a built-in set of 16 assets for development and tests), `top` (the first `catalog.top` by market cap), or `all` (every asset, for production). |
| `catalog.top` | `500` | From 1 to 50000. The assets of the `top` coverage. |
| `catalog.interval_hours` | `24` | From 1 to 168. The time between two runs of the catalog of a source. |
| `catalog.details_per_run` | `200` | From 1 to 10000. The full records (description, links, contracts) read in one run. |
| `catalog.details_max_age_days` | `30` | From 1 to 365. When a full record is read again. |
| `catalog.deactivate_after_days` | `14` | From 1 to 365. Assets that no source listed for this long are marked inactive; only with the `all` coverage. |
| `tickers.interval_seconds` | `120` | From 30 to 3600. The time between two runs of the tickers of a venue. The venues are the sources `binance`, `okx`, `kraken`, `coinbase`, `nobitex`, `wallex`, `ramzinex`, and `tabdeal`; see [Tickers](market-data.md#tickers). |
| `tickers.stale_after_seconds` | `600` | From `interval_seconds` to 86400. A ticker observed longer ago is stale. |
| `tickers.outlier_percent` | `5` | From 1 to 100. A price further than this from the median of the venues is an outlier. |
| `tickers.min_venues` | `3` | From 2 to 20. The fewest venues with a fresh price of the same quote that make a median. |
| `tickers.map_rank_limit` | `1000` | From 1 to 50000. A pair whose symbol several assets share maps to the only one ranked within this limit, or stays unmapped. |
| `tickers.deactivate_pairs_after_hours` | `24` | From 1 to 8760. Pairs that a venue has not listed for this long become inactive. |
| `candles.quotes` | `[USDT, USD, IRT]` | The quote symbols of the pairs whose candles are kept. See [Candles](market-data.md#candles). |
| `candles.max_pairs_per_venue` | `200` | From 1 to 10000. The pairs of a venue whose candles are kept, the best-ranked bases first. |
| `candles.requests_per_run` | `300` | From 1 to 10000. The requests of one run of a venue and resolution. |
| `candles.resolutions.<1m\|5m\|15m\|1h\|1d>.enabled` | `true` | Whether the candles of the resolution are collected. |
| `candles.resolutions.<…>.interval_minutes` | `1`, `5`, `15`, `60`, `360` | From 1 to 1440. The time between two runs of a venue at the resolution. |
| `candles.resolutions.<…>.backfill_days` | `1`, `30`, `90`, `180`, `3650` | From 1 to 36500. How far back the history goes. |
| `candles.resolutions.<…>.retention_days` | `7`, `30`, `90`, `180`, `0` | From 0 to 36500. How long candles are kept, in whole days (`1m`), months, or years (`1d`); `0` keeps them. The backfill never goes past it. |
| `candles.resolutions.<…>.tiers` | `[hot]`, `[hot, active]`, `[hot, active]`, all, all | The [collection tiers](market-data.md#collection-tiers) whose pairs are kept at the resolution: `hot`, `active`, `other`. |
| `tiers.interval_hours` | `24` | From 1 to 168. The time between two computations of the tiers. |
| `tiers.hot_assets` | `[bitcoin, ethereum, tether]` | The slugs of the catalog's assets whose pairs are hot. |
| `tiers.hot_listed` | `true` | Makes hot the pairs whose base is linked to a currency listed on this exchange. |
| `tiers.active_top` | `200` | From 1 to 10000. The pairs, over every venue, that are active by 24-hour volume in USD. |
| `tiers.hysteresis_percent` | `20` | From 1 to 100. An active pair stays active until its rank passes `active_top` by this share. |
| `streams.enabled` | `true` | Runs the [WebSocket streams](market-data.md#live-tickers) of the venues that have one (Binance, OKX, Kraken, Coinbase) and that this node reaches. |
| `streams.tiers` | `[hot]` | The tiers of the pairs that the streams follow. |
| `streams.max_pairs` | `200` | From 1 to 1000. The pairs of one venue's stream, the best-ranked bases first. |
| `streams.max_per_worker` | `2` | From 1 to 16. The streams that one worker holds at once, apart from `max_concurrent_jobs`. |
| `streams.run_minutes` | `60` | From 1 to 1440. How long a worker holds a stream before the workers may share it again. |
| `streams.flush_millis` | `1000` | From 250 to 60000. How often the tickers received are written: a pair is written at most once in this time. |
| `streams.quiet_seconds` | `60` | From 10 to 600. How long a stream may stay quiet before it reconnects. |
| `api.regions` | `[]` (every region) | The regions of the venues that the public routes show: `global`, `ir`. An international release sets `[global]`. |
| `api.cache_seconds` | `30` | From 1 to 3600. How long an answer of the public routes is cached in Redis, shared by every instance, and by clients (`Cache-Control: max-age`). |

### `price_aggregator`

[`cmd/price-aggregator`](price-engine.md), the price engine ([#58](https://github.com/mdastpak/Crypto-Exchange/issues/58)). The server does not read it: it reads the prices from Redis, and the overrides of administrators from PostgreSQL.

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `true` in the example | Follows the providers. An aggregator that is not enabled only answers its probes. |
| `health_addr` | `:8082` | The address of `/system/live`, `/system/ready`, `/metrics`, `/prices`, and `/providers`. Keep it internal. Release mode needs it to name a host, such as `127.0.0.1:8082`, a private address, or a host name, and refuses `:8082`, `0.0.0.0`, and `[::]`, which listen on every interface ([#454](https://github.com/mdastpak/Crypto-Exchange/issues/454)). |
| `admin_token` | none | The bearer token of `GET /prices` and `GET /providers` (`Authorization: Bearer <token>`); without it they answer `401`. Without a token, release mode turns them off (`404`), and outside release mode they are open, with a warning. The probes and the metrics stay open. `PRICE_AGGREGATOR_ADMIN_TOKEN` overrides it; keep it in a secret. |
| `aggregation_interval_ms` | `100` | From 10 to 60000. The time between two aggregations. |
| `vwap_windows_seconds` | `[1, 5, 60, 300]` | From 1 to 86400 each. The windows of the VWAP and the TWAP. Each must be a multiple of a tenth of the shortest. |
| `outlier_threshold_mad` | `3.0` | Above 0. A provider's mid further than this many median absolute deviations from the median is an outlier. |
| `outlier_floor_bps` | `10` | From 0 to 10000. No deviation within this many basis points of the median makes an outlier. |
| `min_providers` | `2` | At least 1, and at least 2 in release mode, so that one venue never sets the reference price on its own ([#454](https://github.com/mdastpak/Crypto-Exchange/issues/454)). The quorum of a live price; below it, the price is stale. Use 3 for a market that quotes real money: with 2, the outlier test cannot tell which venue is wrong, and the median moves halfway towards a manipulated one. |
| `stale_threshold_ms` | `5000` | Above 0. A provider's book older than this does not count. |
| `publish_to_redis` | `true` | Writes the live prices to Redis and publishes the updates to the stream `price:stream` ([Distribution](price-engine.md#distribution), [#59](https://github.com/mdastpak/Crypto-Exchange/issues/59)). Needs `redis`. |
| `publish_to_rabbitmq` | `true` | The leader also publishes the updates to `rabbitmq.exchanges.price_updates`, which the WebSocket forwards to clients. Needs `publish_to_redis`, whose lease elects the leader, and `rabbitmq`. |
| `cache_ttl_ms` | `500` | From 10 to 60000, and at least `aggregation_interval_ms`. The life of a price's key in Redis: a price not written again within it is gone. |
| `lease_ttl_ms` | `2000` | From three intervals to 60000. The life of the publisher's lease: how long the updates stop when the leader dies. |
| `stream_max_len` | `10000` | About how many updates `price:stream` keeps. |
| `signing_key` | none; **required** in release mode with `publish_to_redis` | The PEM file of the Ed25519 private key (PKCS #8) that signs each price in Redis and in the stream ([Integrity of the prices](price-engine.md#integrity-of-the-prices), [#450](https://github.com/mdastpak/Crypto-Exchange/issues/450)). `PRICE_AGGREGATOR_SIGNING_KEY` overrides it. Without it, the prices are unsigned, and a server that verifies refuses them. |
| `providers[].name` | | The provider, unique: `binance`, `coinbase`, `kraken` (with a stream), or `okx`, `nobitex`, `wallex`, `ramzinex`, `tabdeal` (REST only). See [Providers](price-engine.md#providers). |
| `providers[].enabled` | `false` | Whether this node follows it. `nobitex`, `wallex`, `ramzinex`, and `tabdeal` are of the Iran region only. |
| `providers[].type` | | `websocket` (the stream, and REST while it is down) or `rest`. |
| `providers[].symbols` | | The markets it follows, `BASE/QUOTE` or `BASE-QUOTE`, such as `BTC/USDT`. |
| `providers[].ws_endpoint`, `rest_endpoint` | the provider's | Override the addresses: `wss://` and `https://` only. |
| `providers[].timeout_seconds` | `5` | Bounds one REST read. |
| `providers[].reconnect_delay_seconds` | `5` | A tenth of it is the first wait before a reconnection, which doubles up to 30 seconds. |
| `providers[].poll_ms` | `5000` | The time between two REST reads. |
| `providers[].stale_threshold_ms` | | Overrides `stale_threshold_ms` for the provider, such as one read through REST only. |
| `providers[].egress` | `market_data.egress.default` | `direct`, or `proxy` through `market_data.egress.proxy_url`, as in [Egress per node](market-data.md#egress-per-node). |
| `providers[].api_key`, `api_secret`, `passphrase`, `rate_limit` | | Not read: the public streams and tickers need no key. |

### `price`

How the servers read the reference prices in Redis ([Integrity of the prices](price-engine.md#integrity-of-the-prices), [#450](https://github.com/mdastpak/Crypto-Exchange/issues/450)).

| Key | Default | Description |
| --- | --- | --- |
| `verify_keys` | none; **required** in release mode | The PEM files of the Ed25519 public keys (PKIX) of the price aggregators. A price that none of them signed is refused as stale. Two keys allow a rotation. `PRICE_VERIFY_KEYS` overrides it, separated by commas. |
| `signatures` | on with `verify_keys` or in release mode, off otherwise | `on` needs `verify_keys`; `off` trusts every price in Redis, with a warning, and release mode refuses it. `PRICE_SIGNATURES` overrides it. |
| `overrides.max_deviation_bps` | `300` | The bound of an administrator's [price override](price-engine.md#overrides) against the live reference mid, in basis points, from 1 to 10000 ([#453](https://github.com/mdastpak/Crypto-Exchange/issues/453)). An override within it applies at once; one beyond it, or set while the market has no live price, waits for a second administrator. `PRICE_OVERRIDES_MAX_DEVIATION_BPS` overrides it. |
| `overrides.approval_minutes` | `30` | How long an override beyond the bound waits for its approval, from 1 to 1440 minutes; it lapses unapproved after it. `PRICE_OVERRIDES_APPROVAL_MINUTES` overrides it. |

### `platform`

The [maintenance and lockdown controls](api.md#maintenance-and-lockdowns) ([#235](https://github.com/mdastpak/Crypto-Exchange/issues/235)). The controls themselves are in the database, created through the admin API or `cmd/admin platform`; these settings say how each instance applies them.

| Key | Default | Description |
| --- | --- | --- |
| `poll_interval_ms` | `1000` | From 100 to 60000. How often each instance reads the version of the controls, and the controls when it changed. A change made on any instance, or with `cmd/admin`, applies on every instance within this interval; the instance that made it applies it at once. A control that starts or ends on schedule applies at its time, without a read. |
| `stale_after_seconds` | `30` | From 1 to 3600, and longer than `poll_interval_ms`. How long an instance keeps applying the last controls it read when it cannot read them, for example while PostgreSQL fails over. After it, the instance also closes the features of `fail_closed`, until a read succeeds. |
| `fail_closed` | `[deposits, withdrawals, trading]` | The features that an instance closes while it does not know the controls: after `stale_after_seconds` without a read, and from its start until its first read. Refusals answer `503 feature_locked` with `state_unknown`. `["none"]` closes nothing. The other routes stay open. |
| `lift_approval` | `[withdrawals, trading]` | The features whose active lockdown an administrator lifts only with a second one: the first request answers `202`, and another administrator's request lifts it. `["none"]` needs no second administrator. `cmd/admin`, which needs access to the database, lifts at once. |

### `verification`

What each [verification level](api.md#verification-levels) of a user may do ([#157](https://github.com/mdastpak/Crypto-Exchange/issues/157)). These are settings, so that a change of the rules of the Central Bank of Iran needs no release. Load checks them, and every instance reads the same file, so set them the same on each one.

| Key | Default | Description |
| --- | --- | --- |
| `min_level` | `deposit_fiat: 1`, `deposit_crypto: 1`, `trade_otc: 1`, `trade_market: 1`, `withdraw_fiat: 1`, `withdraw_crypto: 2` | The lowest level, from 0 to 2, that may do each action. An action left out takes its default, and an unknown one is refused at startup. Release mode refuses level 0 for `withdraw_fiat` and `withdraw_crypto` ([#440](https://github.com/mdastpak/Crypto-Exchange/issues/440)). |
| `withdrawal_limits` | `IRR`: `1: {daily: "1000000000"}` | The withdrawal limits, per currency symbol (upper case) and level, in units of the currency, with the fee included. `daily` bounds what a user may request in any 24 hours, in all their accounts together; `per_transaction` bounds one request. An empty or absent bound is no bound. `per_transaction` may not be above `daily`. When the key is set, it replaces the defaults instead of adding to them. An entry follows its currency through a rename: a previous symbol of a currency, kept in `currency_symbols` until an administrator releases it, still names it, and the current symbol's entry comes first ([#406](https://github.com/mdastpak/Crypto-Exchange/issues/406)). The key `"*"` holds the default of each level for every currency without an entry, such as a newly listed one or the target of a migration. **Fail closed:** a level that limits some currency, or has a `"*"` default, refuses the withdrawals of a currency that has neither with `403 withdrawal_limit_unconfigured`, instead of leaving them unlimited. A currency with an entry that leaves a level out has no limit at that level, as with `IRR` at level 2 by default. At startup, the server logs a `WARNING` for each listed currency that a network may withdraw and that a level refuses this way. |

Until the identity checks grant levels, an operator grants them with [`admin verification grant`](api.md#granting-a-level).

The default rial limit of level 1, 100 million tomans a day, is a placeholder: set it to the limit that applies to the exchange. Level 2 has no limit of the exchange by default: the payouts of a rial withdrawal follow the transfer limits of the banks and the payment providers, and are split into several transfers when one cannot carry the amount ([#70](https://github.com/mdastpak/Crypto-Exchange/issues/70), [#74](https://github.com/mdastpak/Crypto-Exchange/issues/74)). A currency's own limits per network, `min_withdrawal` and `max_withdrawal` in the [asset registry](#settings-reserved-for-roadmap-features), apply as well.

### `otc`

The [OTC quotes](api.md#otc-quotes) ([#61](https://github.com/mdastpak/Crypto-Exchange/issues/61)). Every instance reads the same file, so set them the same on each one.

| Key | Default | Description |
| --- | --- | --- |
| `quote_ttl_seconds` | `8` | From 5 to 10. How long a quote is firm. |
| `quotes_per_second` | `5` | At least 1. The quote requests of each user, per second, over every instance. |
| `burst` | `10` | At least 1. The requests a user may send at once. |
| `markets` | none | The quoted markets, by symbol such as `BTC/USDT`. A market without an entry is not quoted, so without entries there are no quotes. |
| `inventory_limits` | none | The bounds of the exchange's inventory per currency symbol, for the [executions](api.md#post-userotcexecute) ([#62](https://github.com/mdastpak/Crypto-Exchange/issues/62)): `max_short`, how much more the inventory may give users than they gave it, and `max_long`, how much more it may hold, in units of the currency. A trade that would take the position beyond a bound is refused with `otc_inventory_limit`; one that brings it back toward zero passes. Empty is no bound. A release build requires both for each currency of every market in `markets`, and refuses the trades of a currency without both, such as one [renamed](api.md#currency-migrations) after the file was written. |
| `routing.enabled` | `false` | Routes every quote and execution by the [routing rules](otc-routing.md) ([#386](https://github.com/mdastpak/Crypto-Exchange/issues/386)): a quote is priced with the cost of its route, and refused with `otc_no_route` when no rule gives one. Off, the inventory takes every trade, as before. The rules themselves are versioned data, set through the admin API. |
| `routing.cache_seconds` | `5` | From 1 to 60. How long an instance keeps the active rules before it checks for a new version: a change applies on every instance within it. |
| `routing.max_slippage_bps` | `50` | From 1 to 1000. The [slippage guard](otc-routing.md#routed-orders) of a routed order ([#387](https://github.com/mdastpak/Crypto-Exchange/issues/387)): a buy's limit is at most the reference price × (1 + it), and a sell's at least the reference × (1 − it). |
| `routing.order_timeout_seconds` | `60` | From 5 to 3600. How long a routed order may stay open at its venue. Then it is cancelled, and what it did not fill is routed again. |
| `routing.unknown_grace_seconds` | `120` | From 10 to 3600. How long a routed order whose answer was lost is looked up by its client id before it is placed again, since a venue may not show a new order at once. |
| `routing.quote_state_ms` | `1000` | From 100 to 5000. How long each node keeps the venue state, inventory capacity, and venue usage that it prices the quotes on, shared by every quote ([#509](https://github.com/mdastpak/Crypto-Exchange/issues/509)). The executions always read the state of now. Keep it well under `venues.state.max_age_seconds`. |

Each market prices `reference × (1 ± (spread_bps / 2 + hedge_cost_bps + margin_bps + risk_premium_bps + slippage))`, plus for a buy and minus for a sell. Every part is in basis points of the reference, from 0 to 5000, and their sum must stay under 5000, so that a sell has a positive price.

| Key | Default | Description |
| --- | --- | --- |
| `reference` | the market | The market of the [price engine](price-engine.md) whose price is the reference. |
| `reference_multiplier` | `1` | Converts the reference to the quote currency: `10` for a rial market whose reference is in tomans, such as `USDT/IRR` from `USDT/IRT`. |
| `spread_bps` | `0` | The whole spread; each side takes half. |
| `hedge_cost_bps` | `0` | What covering the trade on the hedging venue costs: its taker fee and the transfer fees. |
| `hedge_cost_fixed` | `0` | A fixed hedge cost per quote, in the quote currency, spread over the notional: it weighs less on a larger quote. |
| `margin_bps` | `0` | The margin over the hedge cost. |
| `margin_bands` | none | `min_quantity` and `margin_bps` from a quantity on, in the base currency, in increasing quantity. |
| `min_margin_bps` | `0` | No quote has a margin under it: a lower margin, of a band or `margin_bps`, is widened to it, so that no quote is given at a loss. |
| `risk_premium_bps` | `0` | Volatility, and inventory far from its target. |
| `slippage_k`, `liquidity` | none | The slippage is `sqrt(slippage_k × quantity / liquidity)`, a fraction of the reference, with `liquidity` in the base currency. Unset is no slippage. |
| `max_slippage_bps` | `0` | A quantity whose slippage would be above it is refused with `quote_too_large`. `0` is no bound. |

Each quote records its parts, and the execution ([#62](https://github.com/mdastpak/Crypto-Exchange/issues/62)) stores them with the trade, so that the margin of every trade is known. A quote's amounts stay within the precision of their currencies, the most decimal places of their networks ([#422](https://github.com/mdastpak/Crypto-Exchange/issues/422)): the quantity is cut to the base currency's, and the total and the fee are rounded against the user to the quote currency's. The precisions are read once a minute per instance. The quotes are signed with a key derived from the `otp-mac` [data key](#keys), which every instance shares, so a quote given on one instance is taken on any other. Without data keys, each instance signs with a key of its own, and only one instance can run.

### `venues`

The connectors of the external exchanges that the OTC trades are covered on ([#384](https://github.com/mdastpak/Crypto-Exchange/issues/384)). See [`docs/venues.md`](venues.md) for what each connector offers. Nothing is sent to a venue that is not enabled, and a venue that is enabled needs a credentials provider.

| Key | Default | Description |
| --- | --- | --- |
| `proxy_url` | empty | The proxy of the venues whose `egress` is `proxy`: `http://`, `https://`, or `socks5://`. Set it with `VENUES_PROXY_URL`; it is never logged. |
| `credentials.provider` | empty | `openbao`, or `file` for development. Release mode refuses `file`. |
| `credentials.file` | empty | The JSON file of the `file` provider: an object of venues, each with `api_key` and `api_secret` (Binance) or `token` (Nobitex). It is read again on every miss of the cache, so a change applies without a restart. Keep it out of Git. |
| `credentials.cache_seconds` | `300` | From 1 to 3600. How long credentials are kept before they are read again, so that a rotation applies within it. Credentials that a venue refuses are read again at once. While the provider cannot be reached, the last credentials are kept. |
| `credentials.openbao.address` | empty | The address of OpenBao or Vault, `https` in release mode. |
| `credentials.openbao.token`, `credentials.openbao.token_file` | empty | The token (`VENUES_OPENBAO_TOKEN`), or a file that an agent renews in place, read on every request (`VENUES_OPENBAO_TOKEN_FILE`). One is required. The token needs only `read` on the secrets of the venues. |
| `credentials.openbao.mount`, `credentials.openbao.prefix` | `secret`, `venues/` | The KV version 2 engine and the prefix of the secrets: a venue reads `<mount>/data/<prefix><venue>`, such as `secret/data/venues/binance`, with the fields `api_key`, `api_secret`, and `token`. |
| `credentials.openbao.ca_cert`, `credentials.openbao.timeout_seconds` | empty, `10` | The CA of OpenBao, and the timeout of a read. |
| `exchanges` | none | The venues, by the name of their connector: `binance` or `nobitex`. |

Each venue of `exchanges`:

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | |
| `mode` | `testnet` | `testnet`, `live`, or `dry_run`, which reads the live venue and logs the orders, withdrawals, and transfers without sending them. Nobitex has no testnet. |
| `egress` | `direct` | `direct`, or `proxy` through `venues.proxy_url`. |
| `base_url` | the mode's | Overrides the address of the venue. |
| `requests_per_minute` | `600` for Binance, `60` for Nobitex | At least 1. Our share of the venue's limit, counted in Postgres (`market_source_usage`, as `venue_<name>`) over every instance. Keep it well under the venue's own limit, which the market data worker may share from the same address. |
| `timeout_seconds` | `10` | From 1 to 60. One request. |
| `recv_window_ms` | `5000` | From 1 to 60000. How long after its timestamp Binance accepts a signed request. |
| `sub_account` | empty | The sub-account of the OTC trades, such as the email of a Binance sub-account; empty is the main account. Nobitex has none. |
| `withdraw_target` | `own_wallet` | `own_wallet` sends a withdrawal from the venue to our hot wallet, which pays the user, so that the venue never sees a user's address ([#388](https://github.com/mdastpak/Crypto-Exchange/issues/388)); `direct` sends it to the user's address. |
| `fee_bps`, `slippage_bps` | `0` | From 0 to 1000. The taker fee of our account at the venue, and the slippage expected of an order there, in basis points, which the [routing rules](otc-routing.md#cost) add to the cost of a leg at the venue ([#386](https://github.com/mdastpak/Crypto-Exchange/issues/386)). |
| `deposit_cost_bps` | `0` | From 0 to 1000. The cost, amortized in basis points of the notional, of moving to the venue what it spends: the fees and the float of our deposits there, which the routing rules add to the cost of every leg at the venue ([#510](https://github.com/mdastpak/Crypto-Exchange/issues/510)). |
| `assets` | none | The venue's assets, by its symbol, each with our `currency` and its `networks`, from the venue's name to ours, such as `{TRX: tron}`. An asset or network that is not here is not routable. Two assets of one currency, or two networks of one network, are refused. `return_network`, one of ours among its `networks`, is the network on which the asset comes back to our wallet after a trade; empty takes the cheapest of its networks that the venue withdraws on ([#510](https://github.com/mdastpak/Crypto-Exchange/issues/510)). An asset that the venue cannot withdraw on any of its networks is not routed as what a venue leg buys. |

`state` configures the [state of the venues](venues.md#state) ([#385](https://github.com/mdastpak/Crypto-Exchange/issues/385)): a job of `cmd/market-worker` per enabled venue takes its snapshots and reconciles it with the books. It is checked while a venue is enabled. Give the server and the worker the same values: the server reads them for the admin overview and the metrics.

| Key | Default | Description |
| --- | --- | --- |
| `state.interval_seconds` | `60` | At least 10. The time between two runs of the state job of a venue. |
| `state.max_age_seconds` | `300` | At least twice `interval_seconds`. A snapshot older than this is unknown: the venue's currencies and markets are not routable until a new one. |
| `state.confirm_runs` | `2` | From 1 to 10. The reconciliations in a row that must find a difference before the currency is held, so that a move in flight between a snapshot and its entry holds nothing. |
| `state.tolerances` | none | The differences that a reconciliation accepts, by our currency symbol, as decimal strings such as `{USDT: "0.01"}`. A currency that is not here accepts none. |

### `anti_phishing`

The [anti-phishing code](api.md#anti-phishing-code) of users ([#375](https://github.com/mdastpak/Crypto-Exchange/issues/375)), which every email to their verified contacts shows. The more emails show a code, and the longer it lives, the more places it can be seen, so the exchange suggests a new one: `GET /user/anti-phishing-code` says so, and a reminder goes by email, which shows the code like every email, and by SMS, which never does, with the number of emails that have shown it. The reminder comes again every `reminder_interval_days` until the code changes.

| Key | Default | Description |
| --- | --- | --- |
| `rotation.max_age_days` | `180` | The age at which a code is due for a change. A negative value turns the bound off. |
| `rotation.max_uses` | `200` | The number of emails after which a code is due for a change. A negative value turns the bound off. With both bounds off, no change is ever suggested and the job does not run. |
| `rotation.reminder_interval_days` | `30` | The time between two reminders to one user, at least 1 |
| `rotation.check_interval_minutes` | `60` | How often each instance looks for the codes that are due, at least 1. Every instance runs the job: each claims the rows it reminds (`FOR UPDATE SKIP LOCKED`), so that a user is reminded once. A reminder that cannot be sent is tried again an hour later, without holding up the others. |

A tighter bound applies to each code from its next look: one whose first reminder was set for a later date waits for that date, or for the use that reaches `max_uses`. A looser one applies at once. The SMS reminder needs an SMS provider with a reminder template: `notifications.sms.kavenegar.anti_phishing_reminder_template` or `notifications.sms.smsir.anti_phishing_reminder_template_id`.

### `withdrawals`

The [withdrawal destinations](api.md#withdrawal-destinations) of users ([#160](https://github.com/mdastpak/Crypto-Exchange/issues/160)), and the [withdrawals](api.md#withdrawals) to them ([#70](https://github.com/mdastpak/Crypto-Exchange/issues/70)).

| Key | Default | Description |
| --- | --- | --- |
| `max_destinations` | `20` | From 1 to 200. How many destinations a user's list may hold, not counting removed ones. One more answers `409 destination_limit_reached`. |
| `fiat_destination_wait_hours` | `0` | From 0 to 720. How long a new card, IBAN, or account waits before a withdrawal may use it. It must be the user's own, so by default it does not wait. |
| `crypto_destination_wait_hours` | `24` | From 0 to 720. How long a new crypto address waits before a withdrawal may use it, so that a hijacked session cannot add an address and withdraw to it at once. |
| `review_above` | none | By currency symbol, the amount from which a withdrawal waits for an administrator before it is paid, such as `USDT: "10000"` and `IRR: "5000000000"`. The amount is what the destination receives, without the fee. A previous symbol of a currency still names it, and the key `"*"` holds the threshold of every currency without an entry ([#406](https://github.com/mdastpak/Crypto-Exchange/issues/406)). **Fail closed:** while the map has any entry, a currency without one and without a `"*"` default is held for review whatever the amount (`review_reason: no_threshold`), instead of never; the server logs a `WARNING` for each such withdrawable currency at startup. Empty, nothing is held. Each value is a positive decimal; a key must be an upper-case symbol or `"*"`. |
| `payouts.provider` | `manual` | Who pays the transfers. `manual` is an administrator, who pays each one by bank or on chain and records it with [`GET /admin/payouts`](api.md#payouts). The APIs of the banks and payment providers, such as Jibit's and Finnotech's, are added as their contracts arrive. |
| `payouts.interval_seconds` | `15` | From 1 to 3600. How often each instance plans the queued withdrawals, sends the payouts that are due, and checks those sent. Every instance runs it, and each claims the rows it works on, so a withdrawal is planned once and a payout sent once. |
| `payouts.timezone` | `Asia/Tehran` | The zone of the rails' hours and of the days of their daily limits. |
| `payouts.rail_order` | `[account, satna, paya, pol, card]` | The bank rails in the order they are tried, of `account` (between two accounts of one bank), `satna`, `paya`, `pol`, and `card`. A card is paid by `card`, an IBAN by `paya`, `satna`, or `pol`, and an account by `account`, at the banks it lists. |
| `payouts.rails.<rail>` | none | The limits of a rail, in rials, from the provider's documents: `min` and `max` per transfer, `daily_per_destination`, `banks` for `account`, and `hours`, such as `08:00-17:30`, when it takes transfers. An empty bound is none. A rail left out is not used, so without rails no rial withdrawal is paid; it waits as `queued`, and the user may cancel it. |

### `keys`

The data-protection keys seal rows and encrypt fields, so that someone with access to the database alone can neither change protected rows unnoticed nor read protected data. They are wrapped by a key-encryption key (KEK) that stays in a key management service. [`docs/data-protection.md`](data-protection.md) describes the key hierarchy and how to rotate keys. No feature uses the keys yet: row seals ([#139](https://github.com/mdastpak/Crypto-Exchange/issues/139)) and field encryption ([#140](https://github.com/mdastpak/Crypto-Exchange/issues/140)) will, and will then require a provider in release mode.

| Key | Default | Description |
| --- | --- | --- |
| `provider` | none | `transit` for the Transit engine of HashiCorp Vault or OpenBao, `local` for development, or empty. Empty, the server logs a warning and loads no keys. With a provider, the server unwraps the keys at startup and creates the first version of each on the first start; it refuses to start when a key cannot be unwrapped. |
| `local.kek` | none | Development only: the KEK itself, 32 random bytes, base64-encoded (`openssl rand -base64 32`). Whoever reads it can unwrap every data key, so release mode refuses `local`. |
| `transit.address` | none | Base URL of the Vault or OpenBao server, such as `https://vault.internal:8200`. Release mode requires `https`. |
| `transit.token` | none | Token with permission to use `encrypt` and `decrypt` of the key. `VAULT_TOKEN` overrides it. |
| `transit.token_file` | none | File that holds the token, read on every request instead of `token`, so that Vault Agent or OpenBao Agent can renew it in place |
| `transit.mount` | `transit` | Path of the Transit engine |
| `transit.key` | none | Name of the Transit key that wraps the data keys |
| `transit.ca_cert` | none | PEM file of the certificate authorities to trust for the server, instead of the system ones |
| `transit.timeout_seconds` | `10` | Timeout of each request to the server |
| `reload_interval_seconds` | `60` | From 5 to 3600. How often each instance checks `data_keys`, and loads a rotation, a retirement, or a re-wrap without a restart ([#233](https://github.com/mdastpak/Crypto-Exchange/issues/233)). An instance that meets a value sealed with a version it does not hold also reloads at once, at most every 5 seconds. |
| `activation_delay_seconds` | `300` | How long after `admin keys rotate` the new version starts writing. Until then every instance only reads with it. At least twice `reload_interval_seconds`, so that every instance has loaded a version before any writes with it. `admin keys rotate` reads it from the configuration it is given. |
| `row_seals.mode` | `enforce` in release mode with `provider`, else `report` | What a [protected row](data-protection.md#row-seals) that does not match its seal does ([#139](https://github.com/mdastpak/Crypto-Exchange/issues/139)). `report` records the finding and still serves the row, and the background verifier seals it again; it is the mode to start with, while a release that seals rows rolls out and the rows written before it are adopted. `enforce` records the finding and refuses the row (a session, an account, or a contact) until an administrator reviews the finding and re-seals the row. `enforce` needs `provider`. Without `provider`, no row is sealed or checked. |
| `row_seals.verify_interval_minutes` | `60` | From 1 to 10080. How often the background verifier walks the protected tables, in batches, on one instance at a time. |

The key service is contacted at startup, when `data_keys` changed, and by the `admin keys` commands. A running server keeps the keys in memory: when a reload fails, because the key service is unreachable, it keeps the keys it has and logs the failure, so it does not depend on the key service between changes.

### `websocket`

| Key | Default | Description |
| --- | --- | --- |
| `allowed_origins` | `[]` | Origins accepted by the WebSocket origin check. HTTP CORS uses `server.cors.allowed_origins` instead. Entries are matched exactly, except `"*"`, which allows every origin ([#47](https://github.com/mdastpak/Crypto-Exchange/issues/47)). With an empty list, only same-origin connections are accepted. Release mode refuses `"*"` and origins that are not `https://`. |
| `ping_interval_seconds` | `30` | How often the server pings each client. A client that does not answer within two intervals is disconnected. |
| `max_message_size_bytes` | `4096` | The largest message accepted from a client, at most 1 MiB. A larger one closes the connection. Clients only send small control messages. |
| `write_timeout_seconds` | `10` | How long a write to a client may take |
| `client_messages_per_second`, `client_message_burst` | `10`, `20` | The messages each connection may send, as a token bucket. A client that sends faster is disconnected. `rate_limits.ws` limits the upgrade requests per address instead. |
| `max_connections` | `10000` | Open connections **per server instance**. Further upgrades get `503`. |
| `max_connections_per_ip` | `20` | Open connections per client address **over all instances**, at most `max_connections`. Further upgrades get `429` (`rate_limited`). The client address honors `server.trusted_proxies`, and IPv6 clients count by `rate_limits.ipv6_prefix_length`. |
| `max_connections_per_user` | `10` | Open connections per signed-in user **over all instances and addresses** ([#234](https://github.com/mdastpak/Crypto-Exchange/issues/234)). Further upgrades get `429` (`too_many_connections`), and a `reauth` that signs in an anonymous connection closes it with `4429`. Anonymous connections count only against their address. |

`max_connections_per_ip` and `max_connections_per_user` are counted in Redis, so they hold however many instances serve the gateway. Each connection holds a place under its address and its user, which its instance refreshes every 20 seconds and which expires a minute after the last refresh, so the places of an instance that was killed without shutting down are freed within a minute. While Redis cannot be reached, each instance counts only its own connections against the same limits, as the rate limiters fall back to a local decision.
| `session_check_seconds` | `60` | How often each instance checks the sessions of its authenticated connections, and closes those whose session ended or whose user can no longer sign in. A revoked session can stay connected for up to this long. Each check reads the database once per session, so a shorter interval costs more queries. |

A connection may bring a user access token, which gets the checks of the `/user/*` routes; see [WebSocket](api.md#websocket).

### `rate_limits`

| Key | Default | Applies to |
| --- | --- | --- |
| `ipv6_prefix_length` | `64` | Every per-client limit, and `websocket.max_connections_per_ip`: an IPv6 client is counted by this prefix of its address, from 32 to 128, because one subscriber holds at least a /64 and could otherwise use a fresh address, and get a fresh budget, for every request. IPv4 addresses, and IPv4-mapped IPv6 addresses, count as the IPv4 address. Logs and the audit log keep the full address. Set it with `RATE_LIMITS_IPV6_PREFIX_LENGTH`. |
| `timeout_ms` | `250` | Every limiter: how long it waits for Redis. A limiter that gets no answer in time treats Redis as unreachable, and its `on_error` decides. The limiters of one request wait at most once together: once one of them finds Redis unreachable, the others decide at once. |
| `rest.requests_per_second`, `rest.burst` | `100`, `200` | Every route, as a token bucket per client IP. The health probes under `/system` are counted in the memory of each instance instead of in Redis, so that they answer while Redis is down. |
| `ws.messages_per_second`, `ws.burst` | `50`, `100` | The WebSocket upgrade request |
| `trading.orders_per_second`, `trading.burst` | `10`, `20` | `/admin/*` and `/user/*`, as a token bucket per signed-in user or administrator, identified by the subject and role of the access token |
| `rest.on_error`, `ws.on_error`, `trading.on_error` | `allow` | What the limiter does with a request while Redis cannot be reached: `allow` lets it through, `deny` rejects it with `503` and `Retry-After: 1` |
| `auth.on_error` | `deny` | The same for the two sign-in limits, which fail closed by default, because they protect the codes against guessing |
| `auth.login_attempts_per_minute` | `5` | Sign-in code verifications: `POST /public/auth/{uuid}` and `POST /admin/auth/{uuid}`, per client IP and route |
| `auth.otp_requests_per_hour` | `10` | Sign-in code requests: `POST /public/auth` and `POST /admin/auth`, per client IP and route |

The token buckets refill continuously and count fractions of a token, so any rate works, also one above 1000 per second. Every response of a limited route carries `X-RateLimit-Limit` and `X-RateLimit-Remaining`, and a `429` carries `Retry-After` in whole seconds, rounded up.

The two `auth` limits are counted in fixed windows of one minute and one hour, which start with a client's first request, so a blocked client is allowed again when its window ends. User and admin sign-in count separately, and the other `/public/*` routes, such as the currency reads, are only subject to the `rest` limit.

Clients behind one address, such as a carrier-grade NAT or an office network, share these budgets, and so do the IPv6 clients of one prefix. Size `auth.otp_requests_per_hour` for the busiest shared address you expect. Raising it does not let anyone flood a single email address or mobile number, because `otp.auth.contact_requests_per_hour` limits the codes sent to each contact.

### `observability`

The logs, metrics, and traces of the server ([#50](https://github.com/mdastpak/Crypto-Exchange/issues/50)); [observability.md](observability.md) describes what they hold. The market worker and `cmd/admin` write structured logs too.

| Key | Default | Meaning |
| --- | --- | --- |
| `logging.level` | `info` | `debug`, `info`, `warn`, or `error`. Set it with `LOG_LEVEL`. |
| `logging.format` | `json` | `json`, or `text` (key=value). |
| `logging.output` | `stdout` | `stdout`, `stderr`, or `file`, at `logging.file_path`, created readable by its owner only. |
| `metrics.enabled` | `false` | Serves the Prometheus metrics on a port of their own. |
| `metrics.port` | `9090` | The port of the metrics, on every interface; keep it private, as the admin routes. |
| `metrics.path` | `/metrics` | The path of the metrics on that port. |
| `tracing.enabled` | `false` | Sends the traces with OTLP over HTTP. |
| `tracing.endpoint` | none | The collector, such as `http://otel-collector:4318`, or a host and port with TLS. Set it with `OTEL_ENDPOINT`. Required with `tracing.enabled`. |
| `tracing.service_name` | `crypto-exchange` | The `service.name` of the traces. |
| `tracing.sample_rate` | `0.1` | The share of the traces kept, from 0 to 1, unless the client sends a sampled `traceparent`, which is followed. |

## Settings reserved for roadmap features

The following sections are parsed, and some receive defaults, but no code uses them yet. They document the intended configuration surface of the [roadmap](https://github.com/mdastpak/Crypto-Exchange/issues/85).

| Section | Purpose | Related issues |
| --- | --- | --- |
| `exchange` | Display name and time zone. The maintenance window that was reserved here is replaced by the scheduled [maintenance controls](api.md#maintenance-and-lockdowns) ([#235](https://github.com/mdastpak/Crypto-Exchange/issues/235)); `exchange.maintenance_window` is no longer read. | none |
| `markets` | Default maker and taker fees, order type switches | [#57](https://github.com/mdastpak/Crypto-Exchange/issues/57), [#77](https://github.com/mdastpak/Crypto-Exchange/issues/77) |
| `custody` | Custody providers per chain. Read: the `xpub` of an enabled provider of `network: tron`, the extended public key of the account m/44'/195'/0', from which the [deposit addresses](api.md#deposit-addresses) are derived; never an extended private key, which stops the server, as does an xpub that does not parse. Without one, the users get no TRON deposit address. With it, the first of `rpc_endpoints` that is not a JSON-RPC one is the node that the [deposit watcher](api.md#deposits) reads, with `api_key` (`TRONGRID_API_KEY`), and is required; it reads every `block_poll_interval_seconds` (3), credits after `confirmations_required` (19), reads `reorg_depth` (19) blocks again after a reorg, starts at `start_block` (0, the newest block) when it has read none, and takes no transfer from `hot_wallet_address` or `cold_wallet_address` as a deposit. `signer` names the [TRON signer](custody.md#the-signer) that pays the withdrawals on TRON: its `url`, which must be `https://`, the server's client certificate and key (`cert_file`, `key_file`), and the CA of the signer's certificate (`ca_file`); certificates that do not load stop the server. Without its `url`, an administrator pays them by hand. With it, the server also asks the signer to [sweep](custody.md#the-servers-sweeps) the credited deposits every `sweep_interval_seconds` (300). | [#68](https://github.com/mdastpak/Crypto-Exchange/issues/68), [#69](https://github.com/mdastpak/Crypto-Exchange/issues/69) |
| `fiat` | Banking providers | [#74](https://github.com/mdastpak/Crypto-Exchange/issues/74) |
| `compliance` | `compliance.kyc.providers` is read for `sumsub`: while it is enabled, in the international region only, the [KYC applications](api.md#kyc-applications) are verified by Sumsub at its `level`, with `api_key` (`SUMSUB_API_KEY`), the app token, `api_secret` (`SUMSUB_API_SECRET`), the secret key that signs the requests, and `webhook_secret` (`SUMSUB_WEBHOOK_SECRET`), which verifies its webhooks, all required with an `https` `endpoint`; `manual`, the review by hand, is the default. `compliance.kyc.storage` is read: while its `endpoint` is set, with the data keys, the [KYC applications](api.md#kyc-applications) store their documents in that S3-compatible `bucket`, encrypted by the server, and with `server_side_encryption` also by the storage (SSE-S3); `access_key` and `secret_key` (`KYC_STORAGE_ACCESS_KEY`, `KYC_STORAGE_SECRET_KEY`) and the bucket are required with it. `compliance.sanctions` is read for its `ofac` provider: while it is enabled, its `endpoint`, the `sdn.csv` of OFAC, is downloaded every `refresh_hours` (24), and the [sanctions rules](aml.md#sanctions-screening) screen against it; a list that no download found current for `max_list_age_hours` (72) holds every operation they screen for review; names match from `name_match_threshold` (0.92), above 0 and at most 1. Chainalysis and TRM are not read yet. `compliance.aml` is read: `enabled` turns the [AML rules](aml.md) on, which evaluate each withdrawal, and `rules_path` names their file; empty is the file built into the release, `config/aml_rules.yaml` of its source. A file that does not load, or that lists the country of the deployment as high-risk, keeps the server from starting. `config.example.yaml` turns them on. | [#72](https://github.com/mdastpak/Crypto-Exchange/issues/72), [#73](https://github.com/mdastpak/Crypto-Exchange/issues/73) |

## Environment variables

Each variable overrides one setting, and an unset or empty variable leaves it unchanged. Integers and `true` or `false` are parsed strictly. Lists are comma-separated. [`.env.example`](../.env.example) lists the variables for a local setup, and a test checks that each of them is read.

| Variable | Setting |
| --- | --- |
| `DEPLOYMENT_REGION` | `deployment.region` |
| `GIN_MODE` | `server.mode`. Older name of `SERVER_MODE`, which takes precedence. |
| `SERVER_MODE` | `server.mode` |
| `SERVER_IP` | `server.ip` |
| `SERVER_PORT` | `server.port` |
| `SERVER_READ_TIMEOUT_SECONDS` | `server.read_timeout_seconds` |
| `SERVER_WRITE_TIMEOUT_SECONDS` | `server.write_timeout_seconds` |
| `SERVER_IDLE_TIMEOUT_SECONDS` | `server.idle_timeout_seconds` |
| `SERVER_TRUSTED_PROXIES` | `server.trusted_proxies`, as a comma-separated list |
| `SERVER_ADMIN_LISTEN_ADDR` | `server.admin_listen_addr` |
| `SERVER_CORS_ALLOWED_ORIGINS` | `server.cors.allowed_origins`, as a comma-separated list |
| `SERVER_TLS_ENABLED` | `server.tls.enabled` |
| `SERVER_TLS_CERT_FILE` | `server.tls.cert_file` |
| `SERVER_TLS_KEY_FILE` | `server.tls.key_file` |
| `SERVER_TLS_BEHIND_PROXY` | `server.tls.behind_proxy` |
| `SERVER_HSTS_ENABLED` | `server.hsts.enabled` |
| `SERVER_HSTS_MAX_AGE_SECONDS` | `server.hsts.max_age_seconds` |
| `SERVER_HSTS_INCLUDE_SUBDOMAINS` | `server.hsts.include_subdomains` |
| `SERVER_SWAGGER_ENABLED` | `server.swagger.enabled` |
| `SERVER_MAX_BODY_BYTES` | `server.max_body_bytes` |
| `SERVER_SHUTDOWN_TIMEOUT_SECONDS` | `server.shutdown_timeout_seconds` |
| `SERVER_DRAIN_SECONDS` | `server.drain_seconds` |
| `POSTGRES_HOST` | `postgres.host` |
| `POSTGRES_PORT` | `postgres.port` |
| `POSTGRES_USER` | `postgres.user` |
| `POSTGRES_PASSWORD` | `postgres.password` |
| `POSTGRES_DB` | `postgres.dbname` |
| `POSTGRES_SSLMODE` | `postgres.sslmode` |
| `POSTGRES_HOSTS` | `postgres.hosts`, as a comma-separated list |
| `POSTGRES_TARGET_SESSION_ATTRS` | `postgres.target_session_attrs` |
| `POSTGRES_STATEMENT_TIMEOUT_MS` | `postgres.statement_timeout_ms` |
| `POSTGRES_LOCK_TIMEOUT_MS` | `postgres.lock_timeout_ms` |
| `POSTGRES_IDLE_IN_TRANSACTION_TIMEOUT_MS` | `postgres.idle_in_transaction_timeout_ms` |
| `POSTGRES_MIGRATION_LOCK_TIMEOUT_SECONDS` | `postgres.migration_lock_timeout_seconds` |
| `POSTGRES_MIGRATIONS_MODE` | `postgres.migrations.mode` |
| `POSTGRES_MIGRATIONS_USER` | `postgres.migrations.user` |
| `POSTGRES_MIGRATIONS_PASSWORD` | `postgres.migrations.password` |
| `POSTGRES_MAX_OPEN_CONNS` | `postgres.max_open_conns` |
| `POSTGRES_MAX_IDLE_CONNS` | `postgres.max_idle_conns` |
| `POSTGRES_CONN_MAX_LIFETIME_MINUTES` | `postgres.conn_max_lifetime_minutes` |
| `POSTGRES_CONN_MAX_IDLE_TIME_MINUTES` | `postgres.conn_max_idle_time_minutes` |
| `REDIS_MODE` | `redis.mode` |
| `REDIS_HOST` | `redis.host` |
| `REDIS_PORT` | `redis.port` |
| `REDIS_USERNAME` | `redis.username` |
| `REDIS_PASSWORD` | `redis.password` |
| `REDIS_SENTINEL_MASTER_NAME` | `redis.sentinel.master_name` |
| `REDIS_SENTINEL_ADDRESSES` | `redis.sentinel.addresses` |
| `REDIS_SENTINEL_USERNAME` | `redis.sentinel.username` |
| `REDIS_SENTINEL_PASSWORD` | `redis.sentinel.password` |
| `REDIS_CLUSTER_ADDRESSES` | `redis.cluster.addresses` |
| `REDIS_DURABLE_WRITES_REPLICAS` | `redis.durable_writes.replicas` |
| `REDIS_DURABLE_WRITES_TIMEOUT_MS` | `redis.durable_writes.timeout_ms` |
| `REDIS_TLS_ENABLED` | `redis.tls.enabled` |
| `REDIS_TLS_CA_FILE` | `redis.tls.ca_file` |
| `REDIS_TLS_SERVER_NAME` | `redis.tls.server_name` |
| `REDIS_TLS_CERT_FILE` | `redis.tls.cert_file` |
| `REDIS_TLS_KEY_FILE` | `redis.tls.key_file` |
| `REDIS_TLS_PRIVATE_NETWORK` | `redis.tls.private_network` |
| `REDIS_DB` | `redis.db` |
| `REDIS_POOL_SIZE` | `redis.pool_size` |
| `REDIS_MIN_IDLE_CONNS` | `redis.min_idle_conns` |
| `REDIS_DIAL_TIMEOUT_MS` | `redis.dial_timeout_ms` |
| `REDIS_READ_TIMEOUT_MS` | `redis.read_timeout_ms` |
| `REDIS_WRITE_TIMEOUT_MS` | `redis.write_timeout_ms` |
| `REDIS_POOL_TIMEOUT_MS` | `redis.pool_timeout_ms` |
| `REDIS_MAX_RETRIES` | `redis.max_retries` |
| `REDIS_ASSUME_NOEVICTION` | `redis.assume_noeviction` |
| `REDIS_CURRENCY_CACHE_TTL_SECONDS` | `redis.currency_cache_ttl_seconds` |
| `RABBITMQ_HOST` | `rabbitmq.host` |
| `RABBITMQ_PORT` | `rabbitmq.port` |
| `RABBITMQ_HOSTS` | `rabbitmq.hosts` (comma-separated) |
| `RABBITMQ_USER` | `rabbitmq.username` |
| `RABBITMQ_PASSWORD` | `rabbitmq.password` |
| `RABBITMQ_VHOST` | `rabbitmq.vhost` |
| `RABBITMQ_TLS_ENABLED` | `rabbitmq.tls.enabled` |
| `RABBITMQ_TLS_CA_FILE` | `rabbitmq.tls.ca_file` |
| `RABBITMQ_TLS_SERVER_NAME` | `rabbitmq.tls.server_name` |
| `RABBITMQ_TLS_CERT_FILE` | `rabbitmq.tls.cert_file` |
| `RABBITMQ_TLS_KEY_FILE` | `rabbitmq.tls.key_file` |
| `RABBITMQ_TLS_PRIVATE_NETWORK` | `rabbitmq.tls.private_network` |
| `JWT_SSL_USER_PRIVATE_KEY` | `jwt.ssl.user.private_key` |
| `JWT_SSL_USER_PUBLIC_KEY` | `jwt.ssl.user.public_key` |
| `JWT_SSL_ADMIN_PRIVATE_KEY` | `jwt.ssl.admin.private_key` |
| `JWT_SSL_ADMIN_PUBLIC_KEY` | `jwt.ssl.admin.public_key` |
| `JWT_ISSUER` | `jwt.issuer` |
| `JWT_ACCESS_TOKEN_EXPIRATION_MINUTES` | `jwt.access_token.expiration_minutes` |
| `JWT_REFRESH_TOKEN_EXPIRATION_MINUTES` | `jwt.refresh_token.expiration_minutes` |
| `JWT_REFRESH_TOKEN_REUSE_GRACE_SECONDS` | `jwt.refresh_token.reuse_grace_seconds` |
| `JWT_SESSIONS_MAX_PER_USER` | `jwt.sessions.max_per_user` |
| `JWT_SESSIONS_MAX_LIFETIME_MINUTES` | `jwt.sessions.max_lifetime_minutes` |
| `OTP_AUTH_NAME` | `otp.auth.name` |
| `OTP_AUTH_TTL_SECONDS` | `otp.auth.ttl_seconds` |
| `OTP_AUTH_LENGTH` | `otp.auth.length` |
| `OTP_AUTH_RETRY_LIMIT` | `otp.auth.retry_limit` |
| `ADMIN_ALLOWED_CIDRS` | `admin.allowed_cidrs`, as a comma-separated list |
| `ADMIN_SESSIONS_MAX_PER_ADMIN` | `admin.sessions.max_per_admin` |
| `ADMIN_SIGN_IN_MIN_RESPONSE_MS` | `admin.sign_in_min_response_ms` |
| `ADMIN_STEP_UP_MINUTES` | `admin.step_up_minutes` |
| `CONTACTS_NEW_CONTACT_COOLDOWN_HOURS` | `contacts.new_contact_cooldown_hours` |
| `SECURITY_CHANGE_HOLD_HOURS` | `security.change_hold_hours` |
| `SECURITY_DENY_LINKS_BASE_URL` | `security.deny_links.base_url` |
| `SECURITY_DENY_LINKS_TTL_HOURS` | `security.deny_links.ttl_hours` |
| `SECURITY_PASSWORD_MIN_LENGTH` | `security.password.min_length` |
| `SECURITY_PASSWORD_MAX_FAILURES` | `security.password.max_failures` |
| `SECURITY_PASSWORD_LOCK_MINUTES` | `security.password.lock_minutes` |
| `LEGAL_SIGNUP_BLOCKED_COUNTRIES` | `legal.signup.blocked_countries`, separated by commas |
| `SECURITY_PASSKEYS_RP_ID` | `security.passkeys.rp_id` |
| `SECURITY_PASSKEYS_RP_NAME` | `security.passkeys.rp_name` |
| `SECURITY_PASSKEYS_ORIGINS` | `security.passkeys.origins`, separated by commas |
| `SECURITY_RECOVERY_MODE` | `security.recovery.mode` |
| `SECURITY_RECOVERY_WAIT_HOURS` | `security.recovery.wait_hours` |
| `SECURITY_RECOVERY_STEPS` | `security.recovery.steps`, separated by commas |
| `SECURITY_SECOND_FACTOR_MODE` | `security.second_factor.mode` |
| `SECURITY_SECOND_FACTOR_STEP_UP_MINUTES` | `security.second_factor.step_up_minutes` |
| `IDENTITY_MOBILE_OWNERSHIP_PROVIDER` | `identity.mobile_ownership.provider` |
| `IDENTITY_MOBILE_OWNERSHIP_ENDPOINT` | `identity.mobile_ownership.endpoint` |
| `IDENTITY_MOBILE_OWNERSHIP_API_KEY` | `identity.mobile_ownership.api_key` |
| `IDENTITY_MOBILE_OWNERSHIP_SECRET_KEY` | `identity.mobile_ownership.secret_key` |
| `IDENTITY_MOBILE_OWNERSHIP_TIMEOUT_SECONDS` | `identity.mobile_ownership.timeout_seconds` |
| `IDENTITY_MOBILE_OWNERSHIP_RECHECK_DAYS` | `identity.mobile_ownership.recheck_days` |
| `FAVORITES_MAX_PER_USER` | `favorites.max_per_user` |
| `MARKET_DATA_ENABLED` | `market_data.enabled` |
| `MARKET_DATA_MODE` | `market_data.mode` |
| `MARKET_DATA_EGRESS` | `market_data.egress.default` |
| `MARKET_DATA_PROXY_URL` | `market_data.egress.proxy_url` |
| `MARKET_DATA_COINGECKO_API_KEY` | `market_data.sources.coingecko.api_key` |
| `MARKET_DATA_COINMARKETCAP_API_KEY` | `market_data.sources.coinmarketcap.api_key` |
| `VENUES_PROXY_URL` | `venues.proxy_url` |
| `VENUES_CREDENTIALS_PROVIDER` | `venues.credentials.provider` |
| `VENUES_CREDENTIALS_FILE` | `venues.credentials.file` |
| `VENUES_OPENBAO_ADDRESS` | `venues.credentials.openbao.address` |
| `VENUES_OPENBAO_TOKEN` | `venues.credentials.openbao.token` |
| `VENUES_OPENBAO_TOKEN_FILE` | `venues.credentials.openbao.token_file` |
| `GEOIP_ENABLED` | `geoip.enabled` |
| `GEOIP_HEADER` | `geoip.header` |
| `GEOIP_DATABASE_PATH` | `geoip.database_path` |
| `GEOIP_RELOAD_INTERVAL_SECONDS` | `geoip.reload_interval_seconds` |
| `GEOIP_MAX_AGE_DAYS` | `geoip.max_age_days` |
| `SITES_DEFAULT` | `sites.default` |
| `SITES_SCHEME` | `sites.scheme` |
| `I18N_DEFAULT_LOCALE` | `i18n.default_locale` |
| `I18N_LOCALES` | `i18n.locales`, as a comma-separated list |
| `PRICE_AGGREGATOR_SIGNING_KEY` | `price_aggregator.signing_key` |
| `PRICE_AGGREGATOR_ADMIN_TOKEN` | `price_aggregator.admin_token` |
| `PRICE_VERIFY_KEYS` | `price.verify_keys` |
| `PRICE_SIGNATURES` | `price.signatures` |
| `PRICE_OVERRIDES_MAX_DEVIATION_BPS` | `price.overrides.max_deviation_bps` |
| `PRICE_OVERRIDES_APPROVAL_MINUTES` | `price.overrides.approval_minutes` |
| `DELISTING_INTERVAL_SECONDS` | `delisting.interval_seconds` |
| `DELISTING_NOTICES_ENABLED` | `delisting.notices.enabled` |
| `PLATFORM_POLL_INTERVAL_MS` | `platform.poll_interval_ms` |
| `PLATFORM_STALE_AFTER_SECONDS` | `platform.stale_after_seconds` |
| `PLATFORM_FAIL_CLOSED` | `platform.fail_closed`, as a comma-separated list |
| `PLATFORM_LIFT_APPROVAL` | `platform.lift_approval`, as a comma-separated list |
| `KEYS_PROVIDER` | `keys.provider` |
| `KEYS_LOCAL_KEK` | `keys.local.kek` |
| `VAULT_ADDR` | `keys.transit.address` |
| `VAULT_TOKEN` | `keys.transit.token` |
| `VAULT_CACERT` | `keys.transit.ca_cert` |
| `KEYS_TRANSIT_TOKEN_FILE` | `keys.transit.token_file` |
| `KEYS_TRANSIT_MOUNT` | `keys.transit.mount` |
| `KEYS_TRANSIT_KEY` | `keys.transit.key` |
| `KEYS_TRANSIT_TIMEOUT_SECONDS` | `keys.transit.timeout_seconds` |
| `KEYS_RELOAD_INTERVAL_SECONDS` | `keys.reload_interval_seconds` |
| `KEYS_ACTIVATION_DELAY_SECONDS` | `keys.activation_delay_seconds` |
| `KEYS_ROW_SEALS_MODE` | `keys.row_seals.mode` |
| `KEYS_ROW_SEALS_VERIFY_INTERVAL_MINUTES` | `keys.row_seals.verify_interval_minutes` |
| `SMTP_PASSWORD` | `notifications.email.password` |
| `KAVENEGAR_API_KEY` | `notifications.sms.kavenegar.api_key` |
| `SMSIR_API_KEY` | `notifications.sms.smsir.api_key` |
| `WS_ALLOWED_ORIGINS` | `websocket.allowed_origins`, as a comma-separated list |
| `WS_PING_INTERVAL_SECONDS` | `websocket.ping_interval_seconds` |
| `WS_MAX_MESSAGE_SIZE_BYTES` | `websocket.max_message_size_bytes` |
| `WS_WRITE_TIMEOUT_SECONDS` | `websocket.write_timeout_seconds` |
| `WS_CLIENT_MESSAGES_PER_SECOND` | `websocket.client_messages_per_second` |
| `WS_CLIENT_MESSAGE_BURST` | `websocket.client_message_burst` |
| `WS_MAX_CONNECTIONS` | `websocket.max_connections` |
| `WS_MAX_CONNECTIONS_PER_IP` | `websocket.max_connections_per_ip` |
| `WS_MAX_CONNECTIONS_PER_USER` | `websocket.max_connections_per_user` |
| `WS_SESSION_CHECK_SECONDS` | `websocket.session_check_seconds` |
| `RATE_LIMITS_TIMEOUT_MS` | `rate_limits.timeout_ms` |
| `RATE_LIMITS_IPV6_PREFIX_LENGTH` | `rate_limits.ipv6_prefix_length` |
| `RATE_LIMITS_REST_REQUESTS_PER_SECOND` | `rate_limits.rest.requests_per_second` |
| `RATE_LIMITS_REST_BURST` | `rate_limits.rest.burst` |
| `RATE_LIMITS_WS_MESSAGES_PER_SECOND` | `rate_limits.ws.messages_per_second` |
| `RATE_LIMITS_WS_BURST` | `rate_limits.ws.burst` |
| `RATE_LIMITS_TRADING_ORDERS_PER_SECOND` | `rate_limits.trading.orders_per_second` |
| `RATE_LIMITS_TRADING_BURST` | `rate_limits.trading.burst` |
| `RATE_LIMITS_AUTH_LOGIN_ATTEMPTS_PER_MINUTE` | `rate_limits.auth.login_attempts_per_minute` |
| `RATE_LIMITS_AUTH_OTP_REQUESTS_PER_HOUR` | `rate_limits.auth.otp_requests_per_hour` |
| `RATE_LIMITS_REST_ON_ERROR` | `rate_limits.rest.on_error` |
| `RATE_LIMITS_WS_ON_ERROR` | `rate_limits.ws.on_error` |
| `RATE_LIMITS_TRADING_ON_ERROR` | `rate_limits.trading.on_error` |
| `RATE_LIMITS_AUTH_ON_ERROR` | `rate_limits.auth.on_error` |
| `LOG_LEVEL` | `observability.logging.level` |
| `OTEL_ENDPOINT` | `observability.tracing.endpoint` |
| `BINANCE_API_KEY` | `api_key` of the `binance` provider in `price_aggregator` (not read yet) |
| `BINANCE_API_SECRET` | `api_secret` of the `binance` provider in `price_aggregator` (not read yet) |
| `FIAT_PROVIDER_API_KEY` | `api_key` of every provider in `fiat` |
| `FIAT_PROVIDER_API_SECRET` | `api_secret` of every provider in `fiat` |
| `CHAINALYSIS_API_KEY` | `api_key` of the `chainalysis` provider in `compliance.sanctions` |
| `TRM_API_KEY` | `api_key` of the `trm` provider in `compliance.sanctions` |
| `SUMSUB_API_KEY` | `api_key` of the `sumsub` provider in `compliance.kyc` |
| `SUMSUB_API_SECRET` | `api_secret` of the `sumsub` provider in `compliance.kyc` |
| `SUMSUB_WEBHOOK_SECRET` | `webhook_secret` of the `sumsub` provider in `compliance.kyc` |
| `TRONGRID_API_KEY` | `api_key` of the custody providers of `network: tron` |
| `KYC_STORAGE_ACCESS_KEY` | `compliance.kyc.storage.access_key` |
| `KYC_STORAGE_SECRET_KEY` | `compliance.kyc.storage.secret_key` |
| `ONFIDO_API_KEY` | `api_key` of the `onfido` provider in `compliance.kyc` |

## Secrets

- Never commit credentials or key material. `config/config.local.yaml`, `.env` files, and `internal/ssl/**/*.pem` are ignored by Git. `config/config.yaml` is ignored as well.
- Prefer environment variables, or files mounted from a secret manager, for passwords and keys.
- Generate separate key pairs for every environment, and rotate them if they are ever exposed.
- Keep the KYC provider's credentials (`IDENTITY_MOBILE_OWNERSHIP_API_KEY`, `IDENTITY_MOBILE_OWNERSHIP_SECRET_KEY`) in the secret manager, with a pair of their own for every environment.
- Mount the price signing key (`price_aggregator.signing_key`, such as `/run/secrets/price-signing.pem`) on the price aggregators only, never on a server; the servers get only its public key (`price.verify_keys`), which may be public. Give every environment its own pair. See [Integrity of the prices](price-engine.md#integrity-of-the-prices).
- Keep the API keys of the exchanges in OpenBao, one secret per venue, with keys that can trade and, where a venue allows it, withdraw only to whitelisted addresses, and bind them to the addresses of our nodes at the venue. The connectors never log them, never put them in a URL, and print them as `[redacted]`.
- Give every environment its own KEK, and the server a Transit token that can only `encrypt` and `decrypt` with it, never read or delete it. See [`docs/data-protection.md`](data-protection.md).
