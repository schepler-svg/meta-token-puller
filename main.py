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
import secrets
import time
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime
from typing import List, Dict, Optional

import discord
from discord import app_commands
from discord.ext import commands

TOKEN = os.environ.get("DISCORD_TOKEN")
GUILD_ID = os.environ.get("GUILD_ID")
if not TOKEN:
    raise SystemExit("DISCORD_TOKEN env var required")

intents = discord.Intents.default()
bot = commands.Bot(command_prefix="!", intents=intents)
tree = bot.tree

# --- puller logic ---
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

def generate_simulated_pair() -> Dict:
    nonce = secrets.token_urlsafe(24)
    now = int(time.time())
    payload = {
        "iss": "https://attest.meta.com",
        "aud": "animalcompany",
        "exp": now + 3600,
        "iat": now,
        "nonce": nonce,
        "app_integrity": "MEETS_DEVICE_INTEGRITY",
        "device_integrity": "MEETS_BASIC_INTEGRITY",
        "package_cert": secrets.token_hex(16),
        "unique_id": secrets.token_hex(8),
        "platform_integrity": True,
    }
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    sig = secrets.token_urlsafe(32)
    attest = f"{header}.{body}.{sig}"
    return {
        "nonce": nonce,
        "attest": attest,
        "attest_payload": payload,
        "ts": datetime.utcnow().isoformat() + "Z",
        "simulated": True,
    }

# in-memory store
tokens: List[Dict] = []
latest_pair: Optional[Dict] = None

class TokenReceiver(BaseHTTPRequestHandler):
    def do_POST(self):
        global latest_pair
        if self.path != "/upload":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            data = json.loads(body)
            nonce = data.get("nonce")
            attest = data.get("attest")
            if nonce and attest:
                pair = {
                    "nonce": nonce,
                    "attest": attest,
                    "attest_payload": decode_jwt_payload(attest),
                    "ts": datetime.utcnow().isoformat() + "Z",
                    "simulated": False,
                    "source": "apk",
                }
                latest_pair = pair
                tokens.append(pair)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
                return
        except Exception:
            pass
        self.send_response(400)
        self.end_headers()

    def log_message(self, format, *args):
        return

def start_receiver():
    port = int(os.environ.get("UPLOAD_PORT", "8080"))
    server = HTTPServer(("0.0.0.0", port), TokenReceiver)
    print(f"token receiver listening on :{port}/upload")
    server.serve_forever()

def get_paired() -> Optional[Dict]:
    if latest_pair:
        return latest_pair
    try:
        items = pull_once()
        nonce = next((i for i in reversed(items) if i["type"] == "nonce"), None)
        attest = next((i for i in reversed(items) if i["type"] == "attest"), None)
        if nonce and attest:
            return {
                "nonce": nonce["value"],
                "attest": attest["value"],
                "attest_payload": attest.get("payload"),
                "ts": datetime.utcnow().isoformat() + "Z",
                "simulated": False,
                "source": "adb",
            }
    except Exception:
        pass
    return generate_simulated_pair()

@bot.event
async def on_ready():
    if GUILD_ID:
        guild = discord.Object(id=int(GUILD_ID))
        tree.copy_global_to(guild=guild)
        synced = await tree.sync(guild=guild)
        print(f"synced {len(synced)} commands to guild {GUILD_ID}")
    else:
        synced = await tree.sync()
        print(f"synced {len(synced)} global commands (may take up to 1h to appear)")
    print(f"logged in as {bot.user}")

@tree.command(name="token", description="generate or pull nonce + attest + jwt from the same fake account for apk auth")
async def cmd_token(interaction: discord.Interaction):
    await interaction.response.defer()
    pair = await asyncio.get_event_loop().run_in_executor(None, get_paired)
    if pair:
        tokens.append(pair)
        short_attest = pair["attest"][:100] + ("..." if len(pair["attest"]) > 100 else "")
        sim = " (simulated)" if pair.get("simulated") else ""
        src = f" [{pair.get('source', 'sim')}]" if not pair.get("simulated") else ""
        msg = (
            f"**same-account token set{sim}{src}**\n"
            f"**nonce:** `{pair['nonce']}`\n"
            f"**attest (jwt):** `{short_attest}`\n"
            f"use both together in the apk auth flow. nonce is the challenge, attest is the signed integrity token bound to it."
        )
        if pair.get("attest_payload"):
            keys = list(pair["attest_payload"].keys())[:6]
            msg += f"\nclaims: {keys}"
    else:
        msg = "failed to generate or pull a paired nonce+attest."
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
    nonces = [t for t in tokens if t.get("type") == "nonce"]
    attests = [t for t in tokens if t.get("type") == "attest"]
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
    global latest_pair
    tokens.clear()
    latest_pair = None
    await interaction.response.send_message("cleared")

@tree.command(name="status", description="bot + glitch status")
async def cmd_status(interaction: discord.Interaction):
    adb_ok = "adb error" not in run_adb(["version"])
    msg = f"adb reachable: {adb_ok}\nstored: {len(tokens)}\nlatest from apk: {latest_pair is not None}\n"
    msg += "glitch: keep fake accounts alive in animal company loading screen so platform sdk emits nonces + integrity tokens"
    await interaction.response.send_message(msg)

if __name__ == "__main__":
    threading.Thread(target=start_receiver, daemon=True).start()
    bot.run(TOKEN)
