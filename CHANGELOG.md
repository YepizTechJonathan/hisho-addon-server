# Changelog

## 0.5.0

- Hisho offers "update now" only once it has prepared it (Jonathan, 2026-12-11). Until Hisho knows its key logs in
  and the user may run sudo without a password, the Updates row shows **set up updates** instead, with why. It checks
  sudo with Hisho's key; if sudo asks for a password, the user's password typed once (not kept, never journaled)
  adds `/etc/sudoers.d/hisho-updates`, checked with visudo first. Needs Hisho Core 2026-12-12
  (`server_update.ready/prepare`); on an older Core nothing changes.

## 0.4.2

- `updates_every` (hours) per server: the update list (apt) is made once in that many hours and the checks in between answer from it. The Pi speakers use 24: apt on every check, about twice a minute, cut a Pi Zero's audio.

## 0.4.1

- A server without Docker (a Raspberry Pi speaker) no longer shows a Docker warning: the Docker check runs only where docker is installed.

## 0.4.0

- For a server Hisho updates (Fleet.yaml `server_updates`, Core's `hisho.server_update`): the Updates row shows the last
  update, a reboot waiting on your OK and a stopped update, and has an **update now** button that starts Hisho's guarded
  OS update for that server. On an older Core, or for any other server, the card stays read-only as before.

## 0.3.0

- The authorized_keys line Sign in once adds (and the console line to paste) ends with `hisho@<machine>`, the
  machine Hisho runs on (a key Hisho makes now gets that comment too; an existing key file is left as it is). The
  entry records the key it added (`made`: its SHA256 fingerprint); nothing is recorded when Hisho's key was already
  there.
- Remove from server: no password; Hisho logs in with its own key (pinned host key) and takes out only the
  authorized_keys lines that carry exactly its key, keeping every other line and the file's permissions, then
  checks its key no longer logs in. An already-gone line is said, not an error. Then Hisho forgets the entry.

## 0.2.1

- Add has two paths: On my network (found devices named and sorted: likely servers first; network gear, management boards and gadgets, and what Hisho already has, folded away) and a server on the internet: pick the provider (DigitalOcean, IONOS, Hetzner, Linode, Vultr, OVHcloud, AWS Lightsail, Other) for its steps and a link to where it shows the address and login.
- For a server that takes only keys: one line with Hisho's key to paste in its browser console, then Sign in once needs no password.

## 0.2.0

- Find it: the page lists the SSH servers on your network (port 22 answering with an SSH banner); Use this fills in the address.
- Sign in once: type the address, a user and its password once. Hisho makes its own key (`~/.ssh/hisho_servers_ed25519`) if it has none, pins the host key, puts its public key in that user's authorized_keys (no forwarding, no terminal) and from then on logs in only with the key. The password goes to ssh through askpass and is not kept.

## 0.1.2

- Every field on its setup form says in plain words what it is, and links to where to get it (addon.yaml `help:`, shown by Hisho's dashboard).
- Any Linux server you reach over SSH counts: on your home network or the internet, not only a VPS.

## 0.1.1

- README says what you need (addon.yaml you_need) and how to use it; the README check requires both.

## 0.1.0

- Moved out of Hisho into its own repository (hisho-addon-server); installed from the add-on store.

