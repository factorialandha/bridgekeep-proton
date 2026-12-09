# Mail apps on your network

Bridgekeep can let the mail apps on your phone and computers (Apple Mail,
Thunderbird, Outlook, K-9/Thunderbird for Android, and others) read and send
your Proton mail through Bridge, at home. It's off until you turn it on.

## Turn it on

In the portal, open **Mail apps** (on a phone: **More > Mail apps**) and
choose **Turn on**. If the computer has more than one home network, you pick
which one. You confirm your portal password, and the host applies it within
5 minutes:

- Bridge restarts once, so mail pauses for about a minute.
- Your Discord alert channel hears about it (and when it's turned off, when it
  fails, and whenever the password is shown), so a change you didn't make gets
  noticed.

On the host, `./bridgekeep mail-apps on` does the same straight away
(`./bridgekeep mail-apps on 192.168.1.20` picks the address), and
`./bridgekeep mail-apps off` and `./bridgekeep mail-apps status` do what they
say.

**Which address.** Only a private home-network address (10.x, 172.16-31.x,
192.168.x) on a normal network interface: never a VPN, container or public
address, never `0.0.0.0`. With one such address, that's it. With several, the
portal's own network address wins, or you choose. Only an address typed on
the host may be a VPN address (such as Tailscale's 100.x), for reaching home
through your own VPN.

## Set up a mail app

The Mail apps page lists what the app asks for. Add the account by hand
("Other", "Manual setup" or similar) as an IMAP account:

| | |
|---|---|
| Username | your Proton address |
| Password | **Show password** on the Mail apps page (Bridge's own password, not your Proton password) |
| Incoming (IMAP) | the host's name ending in `.local`, or its address; port 993 |
| Outgoing (SMTP) | the same; port 465 |
| Security | **SSL/TLS** for both (not STARTTLS, not "none") |
| Sign-in | normal password |

If 993 or 465 is already in use on the host, Bridgekeep picks 1993/2993 or
1465/2465 instead; the page shows the real ports.

Bridgekeep made its own certificate for this, so each app warns once that it
can't verify the server. Continue only if the app shows the SHA-256
fingerprint printed on the Mail apps page. Some computers and mail apps let
you trust the certificate ahead of time; download it from the same page.

## Away from home

The relay turns away connections from outside private network ranges
(private, link-local, and the 100.64.0.0/10 range VPNs such as Tailscale use).
That check is only as good as the addresses it sees: where something rewrites
them (a router that hides the sender of forwarded traffic, or Docker's
userland proxy), it can't tell. It refuses the address Docker's own proxy
would show, and turning it on is refused on rootless Docker. So don't forward
the ports on your router. Use a VPN such as Tailscale or WireGuard to
reach home instead.

## How it works, and why it's safe enough

- **Bridge itself still publishes nothing.** A small relay, the `mail-apps`
  container (`broker/relay.go`, in the Bridge image), publishes one LAN
  address only, never `0.0.0.0`.
- **TLS from the first byte.** Bridge accepts a password without encryption,
  because it expects to sit on `127.0.0.1`. So nothing on your network ever
  talks to Bridge directly: the relay only speaks TLS (1.2 or newer), with its
  own key, and passes the decrypted stream to Bridge over its own internal
  network, `mail-apps-up`. Bridge opens IMAP and SMTP forwarders on that
  network only while mail apps are on, so nothing on the `mail` network (such
  as the analyzer's proxy) gains SMTP, and mail apps have their own
  connection slots. A mail app set to STARTTLS or no encryption fails to connect
  instead of sending the password in the clear.
- **Its own corner.** The relay runs as its own user (10005), read-only, with
  no capabilities, no Bridge data, no secrets and no route to the internet
  (its `mail-lan` network has no masquerade). Its key lives in its own
  volume, `mail-apps-tls`, mode 0600. At most 16 connections per port. The
  certificate lasts 825 days; the host restarts the relay for a new one 30
  days before it ends (apps then ask to trust it again).
- **The password.** Mail apps need Bridge's password, which can read, send and
  delete your mail. The portal fetches it from the sign-in broker only when
  you press **Show password**, only within 2 minutes of confirming your
  portal password, only while mail apps are on, and at most 10 times an hour.
  It's never stored by the portal; each showing is in the audit log and sends
  an alert; the page hides it again after a minute or when you switch away. After you signed in on the host with
  `./bridgekeep relogin`, the host copies the saved sign-in (unchanged) to
  where the broker can read it.
- **Who flips the switch.** The portal never touches Docker: it leaves a
  request in its drop box, and root's `scripts/mail-apps.sh` (from the
  5-minute health check) checks and applies it: turning on at most once per
  2 minutes, turning off any time. It checks first that the Bridge image is
  new enough to have the relay. The result, the address, the offered
  addresses, the ports and the certificate's fingerprint go to `mail-apps.env`
  in the host status folder (0640, readable by the portal); no secret is ever
  written there. One run at a time.
- Turning it off removes the relay, restarts Bridge without its mail-apps
  forwarders, and stops the portal from showing the password.

Older Docker (before 28) ignores the no-masquerade setting on the relay's
network, so the relay could reach the internet; it never tries to, but
update Docker Engine anyway ([linux-host.md](linux-host.md)).

Tests: `broker/relay_test.go` (TLS only, address ranges, connection cap,
certificate, the password endpoint), `tests/mail-apps.sh` (the host script and
the drop box, with stand-ins for Docker), `portal/tests/test_mail_apps.py`,
and the relay part of `tests/smoke.sh` in the image job.
