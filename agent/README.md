# ThreatLens log agent

One Python file, standard library only (Python 3.9+). It follows your web server's access log (Nginx or Apache
combined format) and sends new lines to ThreatLens, where they are checked for attacks.

## What it does on your server

- Reads the log files you name. It never writes to them and needs no root: read access through the `adm` group is enough.
- Starts at the end of each file (add `--from-start` to also send what is already there).
- Follows log rotation and restarts. After a rename it keeps reading the old file until it has been quiet for
  30 seconds (the web server writes to it until it reopens its logs); a copytruncate is noticed even if the file
  grew back past the old position. Its position is saved in a small state file at start and after every
  successful send, so no line is lost or sent twice.
- Sends every 5 seconds or every 500 lines, gzip-compressed over HTTPS. If there is nothing to send for 60 seconds
  it sends an empty "still here" message, so ThreatLens can tell a quiet site from a dead agent.
- If ThreatLens can't be reached (a free instance takes up to a minute to wake), it waits 1, 2, 4… up to 60 s (or
  as long as ThreatLens asks). It holds at most 10,000 lines in memory (`--buffer`); the rest simply wait in the
  log file, so an outage costs nothing as long as the logs aren't deleted. A backlog goes in batches of up to
  5,000 lines.
- Never follows a redirect (the key would go with it): fix `--url` to the final https address if it logs one.
- Before anything leaves the server it masks passwords, tokens, API keys, signatures, JWTs, bearer tokens, emails
  and card numbers, including parameters such as `new_password`, `user[password]` or `refreshToken` (the same rules ThreatLens uses before AI triage). An attack payload hidden inside a `password=` or
  `token=` parameter is masked too, so it can't be detected; everything else is sent as written.
- Refuses a plain `http://` address for anything but localhost, so the site key never travels in clear text
  (`--allow-http` exists for private networks such as the docker-compose demo).

## Install (Linux, systemd)

1. In ThreatLens, open **Sites**, add your site and copy its key (shown once).
2. On the web server:

   ```bash
   sudo useradd --system --no-create-home --groups adm threatlens
   sudo mkdir -p /opt/threatlens-agent /var/lib/threatlens-agent
   sudo cp threatlens_agent.py /opt/threatlens-agent/
   sudo chown threatlens: /var/lib/threatlens-agent
   sudo install -m 600 /dev/null /etc/threatlens-agent.env
   sudoedit /etc/threatlens-agent.env   # THREATLENS_URL=https://your-threatlens
                                        # THREATLENS_KEY=tl_...
   sudo cp threatlens-agent.service /etc/systemd/system/
   # edit --file in ExecStart if your log isn't /var/log/nginx/access.log (repeat --file for several logs)
   sudo systemctl daemon-reload && sudo systemctl enable --now threatlens-agent
   journalctl -u threatlens-agent -f
   ```

3. Within a minute the site's "Last contact" on the Sites page updates. Its baseline starts learning (7 days and
   20,000 requests); signature rules alert from the first line.

The unit runs the agent unprivileged, read-only except for its state directory, capped at 128 MB of memory and
20% of one CPU, at low priority, so it can't slow down or fill the disk of the server it watches.

## Try it locally (any OS)

```bash
THREATLENS_KEY=tl_... python threatlens_agent.py --url http://localhost:8000 --file path/to/access.log --from-start --once
```

`--once` sends everything the files hold and exits (exit code 0 when all of it was accepted).
