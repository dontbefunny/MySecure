"""Küçük bir NSKeyedArchiver çözücü (LuLu kural dosyası gibi Apple arşivlerini okumak için)."""
from __future__ import annotations

import plistlib


def unarchive(data: bytes):
    d = plistlib.loads(data)
    objs = d["$objects"]
    cache: dict[int, object] = {}

    def res(v, depth=0):
        if depth > 60:
            return None
        if isinstance(v, plistlib.UID):
            i = v.data
            if i in cache:
                return cache[i]
            o = objs[i]
            out = conv(o, depth)
            cache[i] = out
            return out
        return conv(v, depth)

    def conv(o, depth):
        if isinstance(o, str) and o == "$null":
            return None
        if isinstance(o, dict):
            cls = None
            if "$class" in o:
                c = objs[o["$class"].data]
                cls = c.get("$classname") if isinstance(c, dict) else None
            if "NS.keys" in o and "NS.objects" in o:
                return {str(res(k, depth + 1)): res(v, depth + 1) for k, v in zip(o["NS.keys"], o["NS.objects"])}
            if "NS.objects" in o:
                return [res(v, depth + 1) for v in o["NS.objects"]]
            if "NS.string" in o:
                return o["NS.string"]
            if "NS.time" in o:
                return o["NS.time"]
            if "NS.data" in o:
                return o["NS.data"]
            out = {k: res(v, depth + 1) for k, v in o.items() if k != "$class"}
            if cls:
                out["__class__"] = cls
            return out
        if isinstance(o, list):
            return [res(v, depth + 1) for v in o]
        return o

    top = d["$top"]
    root = top.get("root") if isinstance(top, dict) else None
    return res(root) if root is not None else {k: res(v) for k, v in top.items()}
