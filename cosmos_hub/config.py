"""Configuration: everything machine specific comes from a JSON file and/or environment variables."""
from __future__ import annotations

import dataclasses
import ipaddress
import json
import os
import pathlib
import platform
import re

_DISK_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


@dataclasses.dataclass
class Disk:
    id: str
    label: str
    machine: str
    root: str
    online: bool = True


@dataclasses.dataclass
class Config:
    db_path: str = "cosmoshub.db"
    machine: str = ""
    host: str = "127.0.0.1"
    port: int = 8765
    allowed_hosts: list = dataclasses.field(default_factory=list)
    allowed_nets: list = dataclasses.field(default_factory=list)
    vault_path: str = ""
    backup_dir: str = ""
    disks: list = dataclasses.field(default_factory=list)

    def disk(self, disk_id):
        return next((d for d in self.disks if d.id == disk_id), None)

    def check_bind(self):
        """Refuse to listen beyond loopback unless the operator says who may connect."""
        if not is_loopback(self.host) and not self.allowed_nets:
            raise ValueError("Binding to a non-loopback address requires allowed_nets (client CIDR list)")
        for net in self.allowed_nets:
            ipaddress.ip_network(net, strict=False)


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _resolve(base, value):
    """Relative paths in a config file are relative to that file, not to the current directory."""
    if not value:
        return ""
    p = pathlib.Path(os.path.expanduser(value))
    return str(p if p.is_absolute() else (base / p).resolve())


def load(path=None, env=None):
    env = os.environ if env is None else env
    path = path or env.get("COSMOSHUB_CONFIG")
    raw, base = {}, pathlib.Path.cwd()
    if path:
        p = pathlib.Path(path).resolve()
        raw = json.loads(p.read_text(encoding="utf-8-sig"))
        base = p.parent
    cfg = Config()
    cfg.machine = env.get("COSMOSHUB_MACHINE") or raw.get("machine") or platform.node() or "this-machine"
    cfg.db_path = _resolve(base, env.get("COSMOSHUB_DB") or raw.get("db_path") or "cosmoshub.db")
    cfg.host = env.get("COSMOSHUB_HOST") or raw.get("host") or cfg.host
    cfg.port = int(env.get("COSMOSHUB_PORT") or raw.get("port") or cfg.port)
    hosts = env.get("COSMOSHUB_ALLOWED_HOSTS")
    cfg.allowed_hosts = [h.strip().lower() for h in (hosts.split(",") if hosts else raw.get("allowed_hosts", [])) if h.strip()]
    nets = env.get("COSMOSHUB_ALLOWED_NETS")
    cfg.allowed_nets = [n.strip() for n in (nets.split(",") if nets else raw.get("allowed_nets", [])) if n.strip()]
    cfg.vault_path = _resolve(base, env.get("COSMOSHUB_VAULT") or raw.get("vault_path"))
    cfg.backup_dir = _resolve(base, env.get("COSMOSHUB_BACKUP_DIR") or raw.get("backup_dir"))
    for item in raw.get("disks", []):
        if not _DISK_ID.fullmatch(str(item.get("id", ""))):
            raise ValueError("Each disk needs an id made of letters, digits, dot, dash or underscore")
        machine = item.get("machine") or cfg.machine
        root = item.get("root", "")
        if machine == cfg.machine:
            root = _resolve(base, root)
        cfg.disks.append(Disk(item["id"], item.get("label") or item["id"], machine, root, bool(item.get("online", True))))
    if len({d.id for d in cfg.disks}) != len(cfg.disks):
        raise ValueError("Duplicate disk id in config")
    return cfg
