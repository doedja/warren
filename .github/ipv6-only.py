"""What ipv6-only.sh needs from the internet: a website, a resolver that adds
translated addresses, and the translation from those to IPv4 (TCP only)."""

import asyncio
import ipaddress
import socket
import struct

PREFIX = ipaddress.ip_address("64:ff9b::").packed[:12]
HUB = ipaddress.ip_address("192.0.2.10").packed
SITE = ipaddress.ip_address("203.0.113.80").packed


class Resolver(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, query, sender):
        end = query.index(0, 12) + 5
        (kind,) = struct.unpack(">H", query[end - 4 : end - 2])
        ip = HUB if b"hub" in query[12:end] else SITE
        data = {1: ip, 28: PREFIX + ip}.get(kind)
        head = struct.pack(">HHHH", 0x8180, 1, 1 if data else 0, 0) + b"\0\0"
        answer = b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 5, len(data)) + data if data else b""
        self.transport.sendto(query[:2] + head + query[12:end] + answer, sender)


async def pump(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


async def translate(reader, writer):
    to, port = writer.get_extra_info("sockname")[:2]
    ip = socket.inet_ntoa(ipaddress.ip_address(to).packed[12:])
    try:
        far = await asyncio.open_connection(ip, port)
    except OSError:
        writer.close()
        return
    await asyncio.gather(pump(reader, far[1]), pump(far[0], writer))


async def site(reader, writer):
    await reader.readuntil(b"\r\n\r\n")
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n")
    await writer.drain()
    writer.close()


async def main():
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Resolver, local_addr=("2001:db8::53", 53))
    await asyncio.start_server(site, "203.0.113.80", 80)
    for ip, port in (HUB, 7000), (HUB, 9000), (SITE, 80):
        await asyncio.start_server(translate, str(ipaddress.ip_address(PREFIX + ip)), port)
    await asyncio.Event().wait()


asyncio.run(main())
