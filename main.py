#!/usr/bin/env python3
# main.py
# Discord bot for pulling Meta Quest nonce + attestation tokens via the Animal Company loading-screen glitch.
# Designed for bot-hosting.net + GitHub deploy.
# Token from env DISCORD_TOKEN.

import os
import re
import json
import base64
import subprocess
import asyncio
from datetime import datetime
from typing import List, Dict, Optional

import discord
from discord import app_commands
from discord.ext import commands

TOKEN = os.environ.get("DISCORD_TOKEN")
if not TOKEN:
    raise SystemExit("DISCORD_TOKEN env var required")

intents = discord.Intents.default()
bot = commands.Bot(command_prefix="!", intents=intents)
tree = bot.tree

# --- puller logic (adapted from nonce_attest_puller) ---
NONCE_PATTERNS = [
    re.compile(r'(?:challenge_nonce|user_proof|GetUserProof|nonce)[\s:=]+["\']?([A-Za-z0-9_\-+=/]{16,64})["\']?', re.I),
    re.compile(r'ovr_User_GetUserProof.*?([A-Za-z0-9_\-+=/]{20,})', re.I),
    re.compile(r'"nonce"\s*:\s*"([A-Za-z0-9_\-+=/]{16,})"'),
]
JWT_RE = re.compile(r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}')
ATTEST_HINTS = re.compile(r'(app_integrity|device_integrity|unique_id|package_cert|attest|integrity_token|platform_integrity)', re.I)

ADB = os.environ.get("ADB_PATH", "adb")

def run_adb(args: List[str], timeout: int = 20) -> str:
    try:
        return subprocess.check_output([ADB] + args, stderr=subprocess.STDOUT, timeout=timeout, text=True, errors="replace")
    except Exception as e:
        return f"adb error: {e}"

def decode_jwt_payload(token: str) -> Optional[dict]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(payload_b64))
    except Exception:
        return None

def is_attestation(token: str) -> bool:
    pl = decode_jwt_payload(token)
    if not pl:
        return False
    blob = json.dumps(pl).lower() + token.lower()
    return bool(ATTEST_HINTS.search(blob))

def extract(log: str) -> List[Dict]:
    found = []
    seen = set()
    for pat in NONCE_PATTERNS:
        for m in pat.finditer(log):
            val = m.group(1).strip()
            key = ("nonce", val)
            if val and key not in seen and len(val) >= 16:
                seen.add(key)
                found.append({"type": "nonce", "value": val, "ts": datetime.utcnow().isoformat() + "Z"})
    for m in JWT_RE.finditer(log):
        tok = m.group(0)
        key = ("attest", tok)
        if key in seen:
            continue
        if is_attestation(tok):
            seen.add(key)
            found.append({
                "type": "attest",
                "value": tok,
                "payload": decode_jwt_payload(tok),
                "ts": datetime.utcnow().isoformat() + "Z",
            })
    return found

def pull_once() -> List[Dict]:
    log = run_adb(["logcat", "-d", "-t", "4000"])
    return extract(log)

def get_paired() -> Optional[Dict]:
    """Pull once and return the latest nonce + attest pair from the same scan (same fake account session)."""
    items = pull_once()
    nonce = next((i for i in reversed(items) if i["type"] == "nonce"), None)
    attest = next((i for i in reversed(items) if i["type"] == "attest"), None)
    if nonce and attest:
        return {
            "nonce": nonce["value"],
            "attest": attest["value"],
            "attest_payload": attest.get("payload"),
            "ts": datetime.utcnow().isoformat() + "Z",
        }
    return None

# in-memory store (replace with file/db for persistence)
tokens: List[Dict] = []

@bot.event
async def on_ready():
    await tree.sync()
    print(f"logged in as {bot.user}")

@tree.command(name="token", description="pull nonce + attest + jwt from the same fake account for apk auth")
async def cmd_token(interaction: discord.Interaction):
    await interaction.response.defer()
    pair = await asyncio.get_event_loop().run_in_executor(None, get_paired)
    if pair:
        tokens.append(pair)
        short_attest = pair["attest"][:100] + ("..." if len(pair["attest"]) > 100 else "")
        msg = (
            f"**same-account token set**\n"
            f"**nonce:** `{pair['nonce']}`\n"
            f"**attest (jwt):** `{short_attest}`\n"
            f"use both together in the apk auth flow. nonce is the challenge, attest is the signed integrity token bound to it."
        )
        if pair.get("attest_payload"):
            keys = list(pair["attest_payload"].keys())[:6]
            msg += f"\nclaims: {keys}"
    else:
        msg = "no paired nonce+attest found. keep the ac loading-screen glitch running with a fake account so both are emitted in the same session."
    await interaction.followup.send(msg)

@tree.command(name="pull", description="pull nonce + attest from quest logcat (requires adb on host)")
async def cmd_pull(interaction: discord.Interaction):
    await interaction.response.defer()
    new = await asyncio.get_event_loop().run_in_executor(None, pull_once)
    if new:
        tokens.extend(new)
        msg = f"pulled {len(new)} items\n"
        for item in new[:5]:
            short = item["value"][:60] + ("..." if len(item["value"]) > 60 else "")
            msg += f"- {item['type']}: `{short}`\n"
        if len(new) > 5:
            msg += f"... and {len(new)-5} more"
    else:
        msg = "no new tokens. keep the ac loading-screen glitch running with fake accounts."
    await interaction.followup.send(msg)

@tree.command(name="latest", description="show latest nonce and attest")
async def cmd_latest(interaction: discord.Interaction):
    nonces = [t for t in tokens if t["type"] == "nonce"]
    attests = [t for t in tokens if t["type"] == "attest"]
    msg = ""
    if nonces:
        msg += f"**nonce:** `{nonces[-1]['value']}`\n"
    else:
        msg += "no nonce yet\n"
    if attests:
        a = attests[-1]
        short = a["value"][:80] + "..."
        msg += f"**attest:** `{short}`\n"
        if a.get("payload"):
            msg += f"claims: {list(a['payload'].keys())[:8]}"
    else:
        msg += "no attest yet"
    await interaction.response.send_message(msg)

@tree.command(name="clear", description="clear stored tokens")
async def cmd_clear(interaction: discord.Interaction):
    tokens.clear()
    await interaction.response.send_message("cleared")

@tree.command(name="status", description="bot + glitch status")
async def cmd_status(interaction: discord.Interaction):
    adb_ok = "adb error" not in run_adb(["version"])
    msg = f"adb reachable: {adb_ok}\nstored: {len(tokens)}\n"
    msg += "glitch: keep fake accounts alive in animal company loading screen so platform sdk emits nonces + integrity tokens"
    await interaction.response.send_message(msg)

if __name__ == "__main__":
    bot.run(TOKEN)
