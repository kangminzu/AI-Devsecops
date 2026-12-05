"""CONNECT-only egress relay for trusted registry/advisory clients.

Submitted build/test programs have a separate, offline network namespace. This
relay pins a public DNS result and refuses IP literals/private/metadata ranges.
The node firewall prevents the analysis and registry UIDs bypassing the relay.
"""

import asyncio
import ipaddress
import os
import re
import socket

DEFAULT_HOSTS = {
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "api.github.com",
    "api.osv.dev",
    "cveawg.mitre.org",
    "codeload.github.com",
}


def destination(authority, allowed):
    if not re.fullmatch(r"[a-z0-9.-]+:443", authority):
        raise ValueError("Only named HTTPS origins are allowed")
    host = authority[:-4]
    if host not in allowed:
        raise ValueError("Origin is not registered")
    return host


async def public_addresses(host):
    loop = asyncio.get_running_loop()
    rows = await asyncio.wait_for(
        loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM), 8
    )
    addresses = list(dict.fromkeys(row[4][0] for row in rows))
    if not addresses or any(not ipaddress.ip_address(a).is_global for a in addresses):
        raise ValueError("Non-public DNS answer refused")
    return addresses


async def relay(reader, writer):
    total = 0
    while chunk := await asyncio.wait_for(reader.read(65536), 90):
        total += len(chunk)
        if total > 256 * 1024**2:
            raise ValueError("Connection byte budget exceeded")
        writer.write(chunk)
        await writer.drain()


async def serve(host="127.0.0.1", port=8889):
    allowed = DEFAULT_HOSTS | {
        v.strip()
        for v in os.getenv("AI_DEVSECOPS_EGRESS_HOSTS", "").split(",")
        if v.strip()
    }
    slots = asyncio.Semaphore(24)

    async def handle(reader, writer):
        upstream = None
        established = False
        tasks = []
        try:
            if slots.locked():
                raise ValueError("Relay capacity exhausted")
            async with slots:
                request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
                if len(request) > 8192:
                    raise ValueError("Proxy headers too large")
                method, authority, version = (
                    request.split(b"\r\n", 1)[0].decode("ascii").split(" ")
                )
                if method != "CONNECT" or version not in {"HTTP/1.0", "HTTP/1.1"}:
                    raise ValueError("CONNECT required")
                remote = destination(authority, allowed)
                addresses = await public_addresses(remote)
                failure = None
                for address in addresses:
                    try:
                        remote_reader, upstream = await asyncio.wait_for(
                            asyncio.open_connection(address, 443), 10
                        )
                        break
                    except (OSError, TimeoutError) as exc:
                        failure = exc
                if upstream is None:
                    raise OSError("Upstream unavailable") from failure
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                established = True
                tasks = [
                    asyncio.create_task(relay(reader, upstream)),
                    asyncio.create_task(relay(remote_reader, writer)),
                ]
                await asyncio.wait(
                    tasks, timeout=1800, return_when=asyncio.FIRST_COMPLETED
                )
        except (
            ValueError,
            UnicodeError,
            OSError,
            TimeoutError,
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
        ):
            if not established:
                writer.write(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
        finally:
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            for stream in (upstream, writer):
                if stream:
                    stream.close()
                    try:
                        await stream.wait_closed()
                    except (OSError, TimeoutError):
                        pass

    server = await asyncio.start_server(handle, host, port, limit=8192)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(serve())
