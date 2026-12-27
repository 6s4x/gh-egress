# gh-egress

Free GitHub Actions egress relays for Cat Bot: one SOCKS5 proxy per runner, reachable only over a private Tailscale tailnet.

## How it works

- Each GitHub Actions job runs a SOCKS5 server inside the runner.
- The server joins your tailnet with `tsnet` (userspace Tailscale, no TUN/root) using an ephemeral reusable auth key.
- Cat Bot on your PC dials `socks5://<runner-tailscale-ip>:1080`; the runner dials `mc.craftmc.pl:25565` from its own Azure egress IP.
- Only `mc.craftmc.pl:25565` is allowed through the relay (`GH_EGRESS_ALLOW`).
- Each job exits after 5h45m; the schedule starts a fresh set 15 minutes later. Ephemeral nodes disappear from Tailscale when the job ends.

## Limits

- GitHub Free: 20 concurrent jobs per account, 6h per job, unlimited minutes on public repositories.
- 3 accounts = 60 concurrent runners. Tailscale Free allows 100 devices (PC + 60 ephemeral nodes fits).
- Runner egress IPs are Azure **datacenter** IPs, not residential, and may be shared across jobs/customers. Test whether `mc.craftmc.pl` accepts them before scaling.
- 1 account / 20 slots = 20 IPs. If the server allows 3-4 bots per IP, that is 60-80 bots from one account. If it is strictly 1 bot per IP, add accounts with prefixes `gh-a`, `gh-b`, `gh-c`.
- GitHub Actions is meant for CI; persistent proxy farms can be flagged. Test with 2 slots first.
- Every account needs its own public repo (workflow file) and `TS_AUTHKEY` secret. Same auth key works in all repos.

## Setup

### 1. Tailscale on your PC

1. Install Tailscale on the PC and sign in (GitHub login is fine).
2. Admin console -> Settings -> Keys -> Generate auth key.
   - Reusable: on
   - Ephemeral: on
   - Expiry: 90 days (rotate before expiry)
3. Copy the key (`tskey-auth-...`).

### 2. Push this repo to GitHub

```powershell
cd C:\Users\golumb\Pictures\project\gh-egress
gh auth login
git init -b main
git add .
git commit -m "gh-egress relay"
gh repo create gh-egress --public --source . --remote origin --push
```

Then add secrets/variables on the repo (Settings -> Secrets and variables -> Actions):

- Secret `TS_AUTHKEY` = the auth key from step 1.
- Optional variable `GH_SLOTS` = `2` for the first test, then `20`.
- Optional variable `GH_PREFIX` = `gh` (use `gh-a`, `gh-b`, `gh-c` for separate accounts).

### 3. Start relays

Actions -> **gh-egress** -> Run workflow. Each job logs its `egress_ip` and `mc.craftmc.pl:25565 tcp=ok|fail`.

### 4. Build the proxy list on the PC

With Tailscale connected on the PC:

```powershell
cd C:\Users\golumb\Pictures\project\gh-egress
go run . discover -dns -out C:\Users\golumb\Pictures\gh-proxies.txt
```

`-dns` writes `socks5://gh-egress-1.tailXXXX.ts.net:1080` names. MagicDNS follows whichever runner currently owns that slot, so the file stays valid across the 6h rotation; Cat Bot's auto-reconnect finds the replacement runner without a reload. If MagicDNS is disabled on the PC, drop `-dns` to write raw `100.x.y.z` Tailscale IPs and re-run `discover` plus Reload after each rotation.

`gh-proxies.txt` contains one line per online runner. Select it in Cat Bot Settings -> proxy file, protocol SOCKS5, enable proxies.

### 5. Cat Bot live test

Point the existing live test at the generated file:

```powershell
cd C:\Users\golumb\Documents\.catbots
$env:CATBOT_LIVE_CRAFTMC = "1"
$env:CATBOT_LIVE_PROXIES = "C:\Users\golumb\Pictures\gh-proxies.txt"
$env:CATBOT_LIVE_BOTS = "2"
go test ./internal/mc -run TestLiveCraftMC -v
```

Start with 2 bots on 2 proxies to verify `infinity-filter` accepts the Azure IPs, then test 2-4 bots on one proxy by repeating the same runner with more bots if needed.

## Notes

- Tailnet ACL default allows your own devices only; the relay is not exposed to the public internet.
- SOCKS auth is no-auth because the listener is tailnet-only. Do not use `tailscale funnel` or expose the port publicly.
- `GH_EGRESS_ALLOW=*` allows any target; default is `mc.craftmc.pl:25565`.
- Local tests: `go test ./...`.
