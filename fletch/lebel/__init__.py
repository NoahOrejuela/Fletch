"""Lebel: inert, profile-driven decoy services (http, tcp, ssh) that report every touch and autoscuttle when
fingerprinted. Part of Fletch; standard library only.

A hive runs in one process on one asyncio loop: no thread per decoy or per connection. Profiles, hive.toml and the
telemetry format are unchanged from earlier Lebel releases, so existing hives load as they are.

    python -m fletch.lebel --help        the command line (also `fletch lebel ...`)
"""
from __future__ import annotations

__version__ = "0.3.0"
TELEMETRY_SCHEMA = 1   # bump only on a breaking change to event fields; consumers check `v`
PROFILE_SCHEMA = 2     # profiles without `schema` are read as 1 (HTTP only)
