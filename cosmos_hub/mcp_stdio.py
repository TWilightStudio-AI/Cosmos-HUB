"""Minimal MCP stdio transport (newline-delimited JSON-RPC 2.0) for read-only tool servers."""
from __future__ import annotations

import json
import sqlite3
import sys

MAX_LINE = 1024 * 1024


def tool(name, description, properties, required=()):
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    }


def bounded(value, default, maximum):
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise ValueError("Integer outside allowed range")
    return value


def text_arg(args, key, maximum=200):
    value = args.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ValueError("%s must be a string of 1-%d characters" % (key, maximum))
    return value


class Server:
    def __init__(self, name, instructions, tools, call):
        self.name, self.instructions, self.tools, self.call = name, instructions, tools, call

    def handle(self, message):
        method, params = message.get("method"), message.get("params") or {}
        if method == "initialize":
            return {
                "protocolVersion": "2024-11-05", "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": self.name, "version": "0.1.0"}, "instructions": self.instructions,
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": self.tools}
        if method == "tools/call":
            try:
                args = params.get("arguments") or {}
                if not isinstance(args, dict):
                    raise ValueError("Arguments must be an object")
                result = self.call(params.get("name"), args)
                return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}], "isError": False}
            except (ValueError, OSError, UnicodeError, sqlite3.Error) as exc:
                return {"content": [{"type": "text", "text": str(exc)}], "isError": True}
        if method in ("resources/list", "resources/templates/list", "prompts/list"):
            key = {"resources/list": "resources", "resources/templates/list": "resourceTemplates", "prompts/list": "prompts"}[method]
            return {key: []}
        raise LookupError("Method not found")

    def run(self, stdin=None, stdout=None):
        stdin = stdin or sys.stdin.buffer
        stdout = stdout or sys.stdout.buffer
        for raw in stdin:
            if len(raw) > MAX_LINE or not raw.strip():
                continue
            request = None
            try:
                request = json.loads(raw)
                if "id" not in request:
                    continue
                response = {"jsonrpc": "2.0", "id": request["id"], "result": self.handle(request)}
            except Exception as exc:  # one bad request must not end the session
                code = -32601 if isinstance(exc, LookupError) else -32600
                response = {
                    "jsonrpc": "2.0", "id": request.get("id") if isinstance(request, dict) else None,
                    "error": {"code": code, "message": "Method not found" if code == -32601 else "Invalid request"},
                }
            stdout.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
            stdout.flush()
