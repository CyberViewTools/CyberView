# Always-on research runner

`scripts/research-runner.mjs` keeps the research loop (`scripts/run-job.mjs flow`) running on a machine that stays on. It is the fastest way to work through the story backlog.

## Why it exists

The scheduled launcher sessions run each research span in one shell call, and that call is capped at 10 minutes, so a span lasts about 7. A researcher needs about 2.5 minutes per story (4 minutes for the slowest quarter). Before 28 November most researchers were stopped before they wrote anything: sweeps handled 0 to 18 of 64 planned stories a run, and the backlog grew to 1,678 stories.

On a machine of your own the loop has no time cap. Each run lasts `flow.minutes` (100), then starts again. Researchers, reviewers, updaters, follow-ups and the outage, claims and grid desks all run inside it.

## How it works with the launchers

- While the runner is working, it holds the research leader lease (`flow:leader` in `data/leases.json`). The launchers' sweep schedules see the lease and stand by ("standby, the research loop is running elsewhere").
- When the runner stops or the machine goes offline, the lease expires within minutes and the launchers take over again. Nothing needs switching by hand.
- Before every run it fetches `main` the same way the launchers do (local changes are stashed, never lost) and mounts the data branch at `./data`. The loop commits and pushes data itself.

## What the machine needs

- Linux or macOS. On Windows, use WSL 2 (Ubuntu): the loop runs bash scripts.
- Node 22 or newer, and git.
- A clone of the repository with push access: an SSH key, or a GitHub token stored by git's credential helper.
- The `claude` CLI, installed and signed in to the Max plan (`claude auth login`). Its research is billed to the subscription, the same as the launchers' research.
- An internet connection that the main publishers' sites don't block. A home connection is usually best: data-centre addresses, GitHub's included, are often refused by Cloudflare.

## Set it up

```bash
git clone https://github.com/CyberViewTools/CyberView.git cyberview
cd cyberview
npm ci
claude auth login                          # once, in a browser
node scripts/research-runner.mjs --check   # every line should start with "ok"
node scripts/research-runner.mjs --once    # one ~100-minute run to try it
```

Then keep it running as a service.

### Linux (systemd)

Save as `~/.config/systemd/user/cyberview-research.service`, changing the path:

```ini
[Unit]
Description=CyberView always-on research runner
After=network-online.target

[Service]
WorkingDirectory=%h/cyberview
ExecStart=/usr/bin/env node scripts/research-runner.mjs
Restart=always
RestartSec=60

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now cyberview-research
loginctl enable-linger "$USER"             # keep it running when you are logged out
journalctl --user -u cyberview-research -f # watch it
```

### macOS

Run it in a `tmux` session (`tmux new -s research 'node scripts/research-runner.mjs'`), or create a launchd agent that runs the same command with `KeepAlive` set.

### Windows (WSL 2)

Inside Ubuntu on WSL, follow the Linux steps. To start it when Windows starts, create a Task Scheduler task that runs `wsl -d Ubuntu -- bash -lc "cd ~/cyberview && node scripts/research-runner.mjs"` at log on. Set the PC's power plan so it doesn't sleep.

## Stop it

- Ctrl+C, or `systemctl --user stop cyberview-research`. It stops after the loop's current step.
- From anywhere in the checkout: `touch .research-runner-stop`. It exits after the current run. Delete the file to allow it to start again.

When it stops, the launchers take over within a few minutes, using subagent research (`flow.research_by: "subagents"`).
