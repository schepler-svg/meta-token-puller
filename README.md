# Meta Nonce + Attest Discord Bot

Pulls challenge nonces and platform integrity (attest) JWTs from the Animal Company loading-screen glitch pool via ADB logcat.

## Setup on bot-hosting.net

1. Create a Discord application + bot at https://discord.com/developers/applications
2. Copy the bot token.
3. Create a GitHub repo, push this folder (main.py + requirements.txt).
4. On bot-hosting.net:
   - Sign in with Discord
   - New deployment → Application → Python
   - Source: GitHub → paste repo URL (or connect for private)
   - Branch: main
   - Entry file: main.py
   - Environment: add `DISCORD_TOKEN` = your bot token (mark Secret)
5. Launch. It installs requirements and starts.
6. Invite the bot to your server (OAuth2 URL with bot + applications.commands scopes).

Push to GitHub and restart the deployment to update.

## Commands

- `/token` — pull nonce + attest JWT from the same fake account session for apk auth
- `/pull` — scan quest logcat for nonce + attest (needs ADB on the host; set ADB_PATH if needed)
- `/latest` — show most recent nonce and attest
- `/clear` — wipe stored tokens
- `/status` — adb check + glitch reminder

## Glitch usage

Keep temporary Meta accounts stuck in the Animal Company loading screen so the Platform SDK still calls GetUserProof and GetIntegrityToken. Run `/token` while the glitch is active. Tokens are short-lived.

For remote hosting, ADB must reach the Quest (USB over IP, wireless ADB, or run the bot locally). Otherwise feed logs manually or extend the bot to accept pasted logcat.
