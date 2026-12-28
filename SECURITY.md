# Security policy

Vossken protects people's passwords. If you found a weakness, we want to know about it, and we
thank you for telling us. This page explains how to report it and what happens then. It is the
same for the app, the core and the server.

> [!WARNING]
> Vossken is still being built, and no outside expert has checked its security so far. Please don't
> use it for your real passwords yet.

## Report a problem

**Please don't write about it in public.** No issue, no pull request, no post. Otherwise attackers
could use the weakness before there is a fix.

Report it privately on GitHub instead:

1. Open the repository where you found the problem:
   [app](https://github.com/devlancehq/vossken_app),
   [core](https://github.com/devlancehq/vossken_core) or
   [server](https://github.com/devlancehq/vossken_server). If you're not sure, take the core.
2. Go to **Security**, then **Report a vulnerability**.
3. Tell us as much as you can:
   - What is affected, and in which version or commit?
   - On which system, such as Android 15 or macOS 26?
   - How can we see it ourselves? Steps or a small example help the most.
   - What could an attacker do with it?

You don't need to be an expert, and your report doesn't have to be perfect. If something looks wrong
to you, tell us.

**Never send us your real master password, Secret Key, vault or backup.** We don't need them, and we
will never ask for them. Use a test vault with made-up data.

## What happens then

| When | What we do |
|---|---|
| Within 7 days | We tell you that we got your report |
| Within 14 days | We tell you if we can confirm it and how serious we think it is |
| Until it's fixed | We keep you up to date and may ask you questions |
| When the fix is out | We publish what happened, and what people should do |

These are our goals. The most serious problems come first.

Please give us time to fix the problem before you publish anything. We suggest 90 days, or less if the
fix is out sooner. If we need longer, we'll talk to you about it.

We're happy to name you when we publish the fix. If you'd rather stay unnamed, just say so. We don't have a
reward program at the moment.

## If you test Vossken

Security research is welcome. If you act in good faith and follow these rules, we won't take legal action
against you:

- Use only your own devices, your own server and your own test data.
- Don't look at, change or delete other people's data. If you come across some by accident, stop and tell us.
- Don't disturb a server that others use, for example by overloading it.
- Don't trick people into giving you access.
- Report what you find to us first, and give us time to fix it.

We can only speak for ourselves. A server that belongs to someone else needs that person's permission.

## Which versions get fixes

| Version | Security fixes |
|---|---|
| The newest release | Yes |
| Older releases | No. Please update |
| `alpha` (before the first release) | Yes |

If you got Vossken from somebody else, such as a changed version, please ask them as well.

## What counts as a security problem

**Please report**

- A way to read a vault without the master password and Secret Key
- A mistake in the encryption, or changed data that Vossken doesn't notice
- Secrets that show up where they don't belong, such as in logs, error messages, screenshots or the clipboard
- Autofill or passkeys that work on the wrong website or in the wrong app
- A way around the lock, or around the fingerprint or face check
- A server that learns more than [it should](https://github.com/devlancehq/vossken_server#what-can-the-server-see), or
  lets someone into another person's vault
- A file, a backup or an answer from a server that makes Vossken crash or hang

**We already know about these**

- The limits of the [core](https://github.com/devlancehq/vossken_core/blob/main/docs/architecture.md#known-limits) and the
  [server](https://github.com/devlancehq/vossken_server/blob/main/docs/self-hosting.md#known-limits)
- A device that is already controlled by an attacker. No password manager can protect an open vault there

Do you have an idea how to make one of them better? Then open a normal issue. If you found a new way to use one of them
for an attack, please report it privately.

## Is your own vault at risk?

If you lost a device, or think that someone knows your master password:

1. **Change your master password** in the app under **Settings**.
2. **Sign out the lost device** under **Settings › Sync › Devices**, if you use sync.
3. **Change the most important passwords in your vault**, such as email and banking, on the websites themselves. This
   matters because the copy on a lost device still opens with the old master password.

## Good to know

This page describes how we work. It doesn't promise that Vossken is free of mistakes, because no software is.
