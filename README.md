<p align="center">
  <img src="docs/logo.svg" alt="The Vossken fox" width="110">
</p>

<h1 align="center">Vossken server</h1>

<p align="center">
  <b>Keeps your Vossken vault the same on all your devices.</b><br>
  It runs on your own machine, and it can't read a single password.
</p>

<p align="center">
  <a href="#what-is-this">What is it?</a> ·
  <a href="#what-can-the-server-see">What it sees</a> ·
  <a href="#set-it-up">Set it up</a> ·
  <a href="docs/self-hosting.md">Full guide</a> ·
  <a href="#for-developers">For developers</a>
</p>

> [!WARNING]
> Vossken is still being built, and no outside expert has checked its security so
> far. Please don't use it for your real passwords yet.

## What is this?

[Vossken](https://github.com/devlancehq/vossken_app) is a password manager for
Android, iPhone and Mac. It keeps your passwords in an encrypted safe on your
device, called the **vault**.

This server is the piece in the middle. When you save a password on your phone, the
server passes it on to your computer. That is its whole job.

**Do I need it?** No. Vossken works completely without a server. You only need one
if you want the same vault on more than one device.

**Do I have to run it myself?** You, or someone you trust. One server can hold the
vaults of a whole family or team, and nobody can look into the vault of anyone else.

## How does it work?

Imagine you send a locked box by mail. The post office carries it, stores it and
hands it over. But it has no key, so it never knows what's inside.

The Vossken server is that post office:

```mermaid
flowchart LR
  A["📱 Your phone<br>locks the box"] -- locked box --> S["🖥️ The server<br>stores it, has no key"]
  S -- locked box --> B["💻 Your computer<br>opens the box"]
```

1. You change something in your vault on your phone.
2. Your phone encrypts it. Only then does it send it to the server.
3. The server stores the encrypted data.
4. Your computer picks it up and decrypts it.

The keys never travel. They are made on your devices and stay there.

## What can the server see?

| The server sees | The server never sees |
|---|---|
| Encrypted data that looks like random noise | Your passwords and everything else in your items |
| How many entries there are and how big they are | The names of your items, folders and devices |
| When something changes and when devices sync | Your master password |
| The IP address of your devices, which it doesn't write to its logs | Your Secret Key |

**What if someone breaks into the server?** They get the left column. To open a vault
they would need the master password **and** the Secret Key, a long random code that
the server never gets. Without it, they can't even start guessing passwords.

## Set it up

This part is for the person who runs the server. You should be comfortable with a
terminal.

**You need**

- A machine that is always on, such as a small server or a home server
- [Docker](https://docs.docker.com/get-started/get-docker/)
- An address your devices can reach, such as `vault.example.com`

### Step 1: Start the server

Replace `vault.example.com` with your own address:

```sh
docker volume create vossken-data
docker run -d --name vossken --restart unless-stopped \
  -p 8443:8443 -v vossken-data:/data \
  -e VOSSKEN_ORIGIN=https://vault.example.com:8443 \
  ghcr.io/devlancehq/vossken-server:0.1.0-beta.1
```

The address has to be exactly the one your devices will use.

Docker downloads the ready-made image by itself. It works on Intel, AMD and ARM machines,
so also on a Raspberry Pi with a 64-bit system. GitHub builds it from the code in this
repository, and only after all tests have passed. You find every version under
[Releases](https://github.com/devlancehq/vossken_server/releases).

Would you rather build it yourself? The
[guide](docs/self-hosting.md#build-the-image-yourself) shows how.

### Step 2: Get your setup link

```sh
docker logs vossken
```

You see three things:

- A **pin**. It is the fingerprint of your server. With it, the app makes sure that it
  really talks to your server and not to someone in between.
- A **setup link**, also as a QR code. It contains the address and the pin.
- An **invite**, which is part of the first link. It lets you put one new vault on the
  server and works once, within 24 hours. So use it right away.

### Step 3: Connect your first device

1. Open Vossken and go to **Settings › Sync › Set up sync**.
2. Scan the QR code or paste the link. Tap **Check server**, then **Use this server**.
3. Confirm with your master password and tap **Encrypt and upload**.

### Step 4: Add your other devices

1. Install Vossken there and choose **I already have a vault › Join a synced vault**.
2. Enter the server's address and pin, and the vault ID. You find the vault ID on your
   first device under **Settings › Sync**.
3. Enter your master password and your Secret Key from your Emergency Kit.

Other devices don't need an invite. Do you want to add another person? Give them an
invite of their own:

```sh
docker exec vossken vossken server invite create
```

> [!TIP]
> Always take the pin and the link from your own server. Never use one that someone
> sent you in a message, unless that person runs the server for you and you can check
> that it's really from them.

## Keep it running

- **Make backups.** The [guide](docs/self-hosting.md#backups) shows how. Keep the file
  `tls-key.pem` safe. If you lose it, every device needs a new pin.
- **A normal reverse proxy doesn't work.** The apps insist on talking to your server
  directly. There is a [way to share a port](docs/self-hosting.md#behind-a-reverse-proxy)
  with other websites, though.
- **Back up your vault too**, in the app under **Settings › Export backup**. You can
  restore it without any server.

The [full guide](docs/self-hosting.md) covers all settings and commands, updates, your
own certificate and running without Docker.

## A closer look

### How the server protects itself

- **No public sign-up.** A new vault needs an invite, or you turn sign-up off.
- **No passwords.** A device logs in with a digital signature. The server only knows
  the public half of the key, which is useless for logging in.
- **Every change is signed.** A stolen session can't change a vault.
- **Failed attempts are limited** per vault and per IP address.
- **Quiet logs.** They contain no IP addresses, vault IDs, invites or keys. There is no
  usage tracking.

### What if the server itself is dishonest?

A bad server can't read or fake your data, but it could try to hide changes or send
old ones. Your devices keep an encrypted list of what they have seen. In most cases
they notice such tricks and warn you. The guide is open about the
[known limits](docs/self-hosting.md#known-limits).

### Two devices change the same item

The newest change wins. The other version isn't lost. It stays in your vault as a
"conflict copy", and you decide what to keep.

## For developers

The server is a single Go program with SQLite built in. It shares only the public
`protocol` package with [vossken_core](https://github.com/devlancehq/vossken_core) and
never imports the encryption code. So it couldn't decrypt anything even by mistake.

```sh
make check        # format, vet, tests, known vulnerabilities
make image-test   # builds the image and tries it out
```

| Folder | What's inside |
|---|---|
| `cmd/vossken` | The program and its commands |
| `api`, `auth`, `invite`, `policy` | Requests, logins, invites and limits |
| `store` | The database |
| `config`, `tlsutil` | Settings and the server's key |

Ideas, bug reports and code are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how
to build, test and which rules the code follows. Did you find a security problem? Please
report it privately, as described in the
[security policy](SECURITY.md).

## License

Copyright (C) 2026 Devlance UG (haftungsbeschränkt)

Vossken server is open source under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only). In short: you may use,
study, change and share it. If you distribute a changed version, or offer it over a
network, you must give its users the source code under the same license.

The licenses of the libraries it includes are in
[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
