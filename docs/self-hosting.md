# Running your own Vossken server

This guide is for the person who runs the server. It starts with the setup and then goes through
everything you may need later. If you only want to know what the server is, read the
[README](../README.md) first.

**In short:** it is one Docker container with one volume. The database is built in. There is only one
setting you have to choose, the address of your server.

> [!NOTE]
> Vossken is still in beta. This guide uses version `0.1.0-beta.1`. If there is a newer one under
> [Releases](https://github.com/devlancehq/vossken_server/releases), use that number instead.

**On this page**

- [Set it up](#set-it-up)
- [Docker Compose](#docker-compose)
- [Settings](#settings)
- [Commands](#commands)
- [Behind a reverse proxy](#behind-a-reverse-proxy)
- [Your own certificate](#your-own-certificate)
- [Updates](#updates)
- [Backups](#backups)
- [Build the image yourself](#build-the-image-yourself)
- [Without Docker](#without-docker)
- [What the server sees](#what-the-server-sees)
- [Known limits](#known-limits)

## Set it up

### 1. Start the server

Replace `vault.example.com` with your address:

```sh
docker volume create vossken-data
docker run -d --name vossken --restart unless-stopped -p 8443:8443 -v vossken-data:/data \
  -e VOSSKEN_ORIGIN=https://vault.example.com:8443 ghcr.io/devlancehq/vossken-server:0.1.0-beta.1
```

Docker downloads the image by itself. It works on amd64 (Intel and AMD) and arm64 machines. GitHub builds it from the
code in this repository, and only after all tests have passed.

`VOSSKEN_ORIGIN` must be **exactly** the address your devices use:

- It starts with `https://`.
- Then comes the host name in lowercase, or an IPv4 address.
- Then the port. Leave it out only if it is 443.
- Nothing after that, not even a slash.

A device that reaches the server under another name or port can't log in.

### 2. Read the first output

```sh
docker logs vossken
```

You see something like this, and the last link also as a QR code:

```
Vossken server <version> · https://vault.example.com:8443 · sign-up: invite
pin: sha256/YlmHooYeaSUZ8Bufwii4lyuw65t1FZb9zPYOUwYUR84=
setup link (join an existing vault): vossken://server?url=…&pin=…

First start: set up your vault with this link (one use, valid until …):
vossken://server?url=…&pin=…&invite=…
```

- The **pin** is the fingerprint of your server. The apps use it to make sure they talk to your server and
  not to someone in between.
- The **first link** is for joining a vault that is already on the server.
- The **second link** contains an **invite** for one new vault. Use it right away. It works once and only for
  24 hours. Until then, everyone who can read the logs can see it.

### 3. Connect your first device

1. In the app, go to **Settings › Sync › Set up sync**.
2. Open the second link on the device, scan the QR code, or type in the address, pin and invite.
3. Tap **Check server**, then **Use this server**.
4. Confirm with your master password and tap **Encrypt and upload**.

### 4. Connect your other devices

1. On the welcome screen, choose **I already have a vault › Join a synced vault**.
2. Enter the server address and the pin, or open the first link.
3. Enter the **vault ID**. You find it on your first device under **Settings › Sync**.
4. Enter your master password and your Secret Key.

You don't need an invite for this.

> [!IMPORTANT]
> Always copy the pin from your own server, with `docker logs` or `vossken server pin`. Never use a pin that
> someone sent you in a message.

## Docker Compose

If you prefer Docker Compose, use this. The same file is in the repository as
[`docker-compose.yml`](../docker-compose.yml), with some optional settings as comments.

```yaml
services:
  vossken:
    image: ghcr.io/devlancehq/vossken-server:0.1.0-beta.1
    restart: unless-stopped
    ports:
      - "8443:8443"
    volumes:
      - vossken-data:/data
    environment:
      VOSSKEN_ORIGIN: https://vault.example.com:8443

volumes:
  vossken-data:
```

Start it and read the first output:

```sh
docker compose up -d
docker compose logs vossken
```

## Settings

You set everything with environment variables, or with flags such as `-origin`. There is no config file. If a
setting is unknown or wrong, the server doesn't start and tells you why. It never guesses.

**The ones you may need**

| Setting | Normally | What it does |
|---|---|---|
| `VOSSKEN_ORIGIN` | (required) | The address your devices use |
| `VOSSKEN_SIGNUP` | `invite` | `invite`: a new vault needs an invite. `closed`: no new vaults |
| `VOSSKEN_LISTEN` | `:8443` | The port the server listens on |
| `VOSSKEN_DATA_DIR` | `/data` | The folder for the database and the keys |
| `VOSSKEN_TLS_CERT`, `VOSSKEN_TLS_KEY` | (empty) | [Your own certificate](#your-own-certificate) and key as PEM files. If empty, the server makes its own |

**Limits for each vault**

| Setting | Normally | What it does |
|---|---|---|
| `VOSSKEN_MAX_RECORDS` | `50000` | How many entries, including deleted ones |
| `VOSSKEN_MAX_VAULT_BYTES` | `100MiB` | How big a vault can be |
| `VOSSKEN_MAX_RECORD_BYTES` | `256KiB` | How big one entry can be |
| `VOSSKEN_MAX_BODY_BYTES` | `8MiB` | How much a device can upload at once |
| `VOSSKEN_MAX_PULL_BYTES` | `8MiB` | How much a device gets at once |

**Logins**

| Setting | Normally | What it does |
|---|---|---|
| `VOSSKEN_ACCESS_TTL` | `15m` | How long an access token works |
| `VOSSKEN_REFRESH_TTL` | `720h` | After 30 days without sync, a device has to log in again |
| `VOSSKEN_INVITE_TTL` | `168h` | How long a new invite is valid (7 days) |
| `VOSSKEN_RATE_PER_IP` | `30` | Failed attempts per minute from one IP address |
| `VOSSKEN_RATE_PER_VAULT` | `10` | Failed logins and signed actions per minute for one vault |

`vossken server help` shows all settings.

## Commands

You manage the server on the machine where it runs. There is no admin page, so nobody can attack one.

**Invite someone**

```sh
docker exec vossken vossken server invite create
```

This prints a setup link, valid for 7 days. You see it only **once**, because the server doesn't store the invite
itself. Give every person their own. One invite is for one vault.

```sh
docker exec vossken vossken server invite create --expires 24h --count 3
docker exec vossken vossken server invite ls
docker exec vossken vossken server invite rm <id>
```

**See and sign out devices**

```sh
docker exec vossken vossken server device ls <vault-id>
docker exec vossken vossken server device rm <vault-id> <device-id>
```

You find the vault ID in the app under **Settings › Sync**. The server knows devices only by random IDs. Their
names are shown in the app. A device you remove can't sync with that ID anymore.

**Everything else**

| Command (after `docker exec vossken`) | What it does |
|---|---|
| `vossken server pin` | Shows the pin and the link for joining |
| `vossken server backup /data/backup.db` | Copies the database while the server runs |
| `vossken server healthcheck` | Ends with 0 if all is well. Docker uses it |
| `vossken version` | Shows the version |
| `vossken server help` | Shows every command and setting |

## Behind a reverse proxy

A normal reverse proxy **doesn't work** with Vossken. This includes nginx with `proxy_pass`, Caddy with
`reverse_proxy`, Traefik with HTTP routers and the Cloudflare proxy.

Why? Such a proxy opens the encrypted connection and shows its own key. The apps expect the key of your server. The
pin doesn't match, so they refuse to connect. This protects you, because an attacker in between would look exactly
the same.

You can still share port 443 with other websites. The proxy has to pass the connection on **without opening it**:

- **nginx:** a `stream` block with `ssl_preread on;`
- **Traefik:** a TCP router with `tls.passthrough=true`

Then set `VOSSKEN_ORIGIN` to the address your devices use, such as `https://vault.example.com`.

## Your own certificate

You don't need one. The server makes its own on the first start, and the pin keeps the connection safe. The apps
check only the pin, so a public certificate doesn't add any protection. It is useful only if you use the same name
for other things too.

If you want one anyway, for example from Let's Encrypt:

1. Set `VOSSKEN_TLS_CERT` and `VOSSKEN_TLS_KEY`.
2. **Always renew it with the same key.** With certbot, use `--reuse-key`.

The pin is made from the key. A new key means a new pin. Every device then shows **Server identity changed** and
needs the new pin under **Settings › Sync › Enter new pin**.

## Updates

1. [Make a backup](#backups).
2. Look up the newest version under [Releases](https://github.com/devlancehq/vossken_server/releases).
3. Remove the old container. Your data stays in the volume:

   ```sh
   docker rm -f vossken
   ```

4. Start it again with the same `docker run` command as before, but with the new version number.

With Docker Compose, change the version number in your `docker-compose.yml` instead of steps 3 and 4. Then run
`docker compose up -d`.

Your vaults, invites and the pin are in the volume, so they stay. If the database needs an update, the server first
makes a copy (`vossken.db.pre-vN`) and then updates it by itself.

You can't go back to an older version afterwards. An old server refuses a newer database. To go back, restore your
backup.

## Backups

These files are important. They are all in the volume:

| File | What it is | If you lose it |
|---|---|---|
| `vossken.db` | All vaults (encrypted), invites and logins | Each vault needs a new invite, and a device has to upload it again |
| `tls-key.pem` | The key behind the pin | Every device needs a new pin |
| `server-secret` | A random value that hides which vault IDs exist | Not serious. A new one is made |

While the server runs, there are also `vossken.db-wal` and `vossken.db-shm`.

### Make a backup

You don't have to stop the server:

```sh
docker exec vossken vossken server backup /data/backup-$(date +%F).db
docker cp vossken:/data/backup-$(date +%F).db .
docker cp vossken:/data/tls-key.pem .
docker cp vossken:/data/server-secret .
```

Keep these files private, above all `tls-key.pem`. Someone who has it could pretend to be your server. Even then,
they couldn't read any vault.

### Restore a backup

1. Stop the container.
2. Put the backup into the volume as `vossken.db`. Delete the old `vossken.db-wal` and `vossken.db-shm`.
3. Put `tls-key.pem` and `server-secret` next to it.
4. All three files need the permission 0600 and must belong to the user 65532.
5. Start the container.

Devices that synced after the backup notice that the server is behind. They upload their changes again.

> [!TIP]
> Also make backups in the app, under **Settings › Export backup**. They matter even more, because you can
> restore them without any server.

## Build the image yourself

You don't have to trust our image. You can build the same server from the code. For this you need
[Go](https://go.dev/dl/), Docker, Git and `make`:

```sh
git clone --branch v0.1.0-beta.1 https://github.com/devlancehq/vossken_server.git
cd vossken_server
make image-local
```

Then write `vossken-server:latest` wherever this guide says `ghcr.io/devlancehq/vossken-server:0.1.0-beta.1`.

## Without Docker

The server is a single program. For Linux, you can download it. Use `arm64` instead of `amd64` on an ARM machine:

```sh
curl -fLO https://github.com/devlancehq/vossken_server/releases/download/v0.1.0-beta.1/vossken-linux-amd64
curl -fLO https://github.com/devlancehq/vossken_server/releases/download/v0.1.0-beta.1/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
sudo install -m 755 vossken-linux-amd64 /usr/local/bin/vossken
```

The third line checks that the file is complete and unchanged. It has to say `OK`.

On macOS, build it yourself with `make build`. You need [Go](https://go.dev/dl/) for this, and find the program in
`bin/vossken`.

Then start it:

```sh
vossken server start -origin https://vault.example.com:8443 -data-dir /var/lib/vossken
```

The other commands need the same two options:

```sh
vossken server invite create -origin https://vault.example.com:8443 -data-dir /var/lib/vossken
```

Run it as its own user without special rights. With systemd, a service could contain this:

```ini
[Service]
ExecStart=/usr/local/bin/vossken server start
User=vossken
StateDirectory=vossken
Environment=VOSSKEN_ORIGIN=https://vault.example.com:8443
Environment=VOSSKEN_DATA_DIR=/var/lib/vossken
Restart=on-failure
```

To use port 443, add `AmbientCapabilities=CAP_NET_BIND_SERVICE` and `Environment=VOSSKEN_LISTEN=:443`. Then leave the
port out of `VOSSKEN_ORIGIN`.

## What the server sees

| It sees | It never sees |
|---|---|
| Encrypted entries, how many and how big | What's in them |
| When they change | Names of items, folders and devices |
| The vault ID and a random ID for each device | Your master password |
| The day a device was added and last seen | Your Secret Key and all other keys |
| When a device logs in, and its IP address | |

The IP address is only used to limit failed attempts. The logs contain no IP addresses, vault IDs, tokens or invites.

## Known limits

We would rather tell you now than let you find out later.

### About security

- **The first invite is in the logs.** Until it is used or 24 hours have passed, anyone who can read the container's
  logs could use it. They could create a vault of their own, but not open yours. If you're not sure, delete it with
  `invite rm`.
- **A dishonest server is noticed in most cases, but not all.** Your devices keep an encrypted list of all entries the
  server has accepted. They warn you if it hides something or sends old versions. But a new device has to trust what
  it gets first. And a server could keep two devices apart for good by never showing them each other's changes.
- **Signing out a device only stops its sync.** The vault on it stays there. All devices of a vault share one login
  key. So someone with a modified app who knows the master password and Secret Key could join again. If that is
  possible, change the master password.
- **A new master password doesn't lock a lost device.** It stops the sync. But the vault that is already on the lost
  device still opens with the old password. For this case you need the device's own screen lock and remote wipe.
- **Deleted data can live on** in your own backups and snapshots.
- **Unknown vault IDs look like real ones**, so nobody can find out which exist. There is an exception. A vault that
  was created with other limits than you have today can be told apart. We designed the response times to be equal,
  but haven't measured them.

### About everyday use

- **Two situations look the same in the app.** If the vault was deleted from the server or the master password was
  changed, other devices show **Sync paused** with **Enter password** and **Turn off sync**. Telling them apart would
  reveal which vault IDs exist.
- **Failed attempts are counted in memory.** The count starts again when the server restarts. This isn't a risk,
  because keys, tokens and invites are far too long to guess. Correct logins always work, so nobody can lock you out.
- **Turning sync off can leave a login behind.** If you turn it off without deleting the vault, and the app was
  restarted before, the server keeps the login until it runs out after 30 days. The app deletes its own copy at once.
- **You can't cancel a sync** in the app. It stops by itself if the server doesn't answer.
- **Large vaults need some room.** The list from above takes up to 64 entries and about 100 bytes for each entry. For
  large vaults, keep `VOSSKEN_MAX_RECORD_BYTES` at 128 KiB or more.
