# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import chronos, results, sugar, sequtils, strutils
import ./serialization
import stew/endians2
import libp2p/[multicodec, multiaddress, nameresolving/nameresolver, peerid]

const
  PeerIdByteLen = 39 # ed25519 and secp256k1 multihash length
  MinMultiAddrComponentLen = 2
  MaxMultiAddrComponentLen = 5 # quic + circuit relay

# TODO: Add support for ipv6 and ws/wss/sni

proc getBaseTransport*(
    multiAddr: MultiAddress
): Result[MultiAddress, string] {.raises: [].} =
  ## Extracts the base transport portion of a multiaddress, stripping any
  ## circuit-relay suffix (/p2p/<relay>/p2p-circuit).
  ## Returns the base address (e.g., /ip4/.../tcp/... or /ip4/.../udp/.../quic-v1).
  let sma = multiAddr.items().toSeq()

  if not (sma.len >= MinMultiAddrComponentLen and sma.len <= MaxMultiAddrComponentLen):
    return err("Invalid multiaddress format")

  let isCircuitRelay = ?multiAddr.contains(multiCodec("p2p-circuit")).mapErr(x => $x)
  let baseP2PEndIdx = if isCircuitRelay: 3 else: 1

  try:
    if sma.len - baseP2PEndIdx < 0:
      return err("Invalid multiaddress format")
    ok(sma[0 .. sma.len - baseP2PEndIdx].mapIt(it.tryGet()).foldl(a & b))
  except LPError as exc:
    err("Could not obtain base address: " & exc.msg)

proc resolveMultiAddr*(
    multiAddr: MultiAddress, resolver: NameResolver
): Future[Result[MultiAddress, string]] {.async: (raises: [CancelledError]).} =
  ## Returns `multiAddr` with an IPv4 address in place of its DNS name.
  ## Call this before `multiAddrToBytes`, because a Sphinx hop has no space for a name.
  ## The result is the first answer that has an IPv4 TCP or QUIC-v1 transport.
  ## The other components, such as a circuit relay suffix, stay the same.
  ## An address with no DNS name stays the same and needs no `resolver`.
  if not multiAddr.containsDnsComponent():
    return ok(multiAddr)
  if resolver.isNil():
    return err("no name resolver configured for DNS multiaddress")

  let candidates =
    try:
      await resolver.resolveMAddress(multiAddr)
    except MaError as exc:
      return err("could not resolve DNS multiaddress: " & exc.msg)
    except TransportAddressError as exc:
      return err("could not resolve DNS multiaddress: " & exc.msg)

  for candidate in candidates:
    let transport = getBaseTransport(candidate).valueOr:
      continue
    if TCP_IP4.match(transport) or QUIC_V1_IP4.match(transport):
      return ok(candidate)
  err("no IPv4 TCP or QUIC-v1 address resolved from DNS multiaddress")

proc multiAddrToBytes*(
    peerId: PeerId, multiAddr: MultiAddress
): Result[seq[byte], string] {.raises: [].} =
  var ma = multiAddr
  var res: seq[byte] = @[]

  let baseAddr = ?getBaseTransport(multiAddr)

  # Only IPV4 is supported
  let isCircuitRelay = ?ma.contains(multiCodec("p2p-circuit")).mapErr(x => $x)

  let isQuic = QUIC_V1_IP4.match(baseAddr)
  let isTCP = TCP_IP4.match(baseAddr)

  if not (isTCP or isQuic):
    return err("Unsupported protocol")

  # 4 bytes for the IP
  let ip = ?ma.getPart(multiCodec("ip4")).value().protoArgument().mapErr(x => $x)
  res.add(ip)

  var port: string
  if isQuic:
    res.add(1.byte) # Protocol byte
    let udpPortPart = ma.getPart(multiCodec("udp")).value()
    port = $udpPortPart
  elif isTCP:
    res.add(0.byte) # Protocol byte
    let tcpPortPart = ma.getPart(multiCodec("tcp")).value()
    port = $tcpPortPart
  let portNum = ?catch(port.split('/')[2].parseInt()).mapErr(x => x.msg)
  res.add(portNum.uint16.toBytesBE())

  if isCircuitRelay:
    let relayIdPart = ?ma.getPart(multiCodec("p2p")).mapErr(x => $x)
    let relayIdBytes = ?relayIdPart.protoArgument().mapErr(x => $x)
    let relayId = ?PeerId.init(relayIdBytes).mapErr(x => $x)
    if relayId.data.len != PeerIdByteLen:
      return err("unsupported PeerId key type, only Secp256k1 keys are supported")
    res.add(relayId.data)

  # PeerID (39 bytes)
  if peerId.data.len != PeerIdByteLen:
    return err("Unsupported PeerId key type, only Secp256k1 keys are supported")
  res.add(peerId.data)

  if res.len > AddrSize:
    return err("Address must be <= " & $AddrSize & " bytes")

  return ok(res & newSeq[byte](AddrSize - res.len))

proc bytesToMultiAddr*(bytes: openArray[byte]): MaResult[(PeerId, MultiAddress)] =
  if bytes.len != AddrSize:
    return err("Address must be exactly " & $AddrSize & " bytes")

  let
    ip = bytes[0 .. 3].mapIt($it).join(".")
    protocol = if bytes[4] == 0: "tcp" else: "udp"
    quic = if bytes[4] == 1: "/quic-v1" else: ""
    port = uint16.fromBytesBE(bytes[5 .. 6])
    # peerId1 represents the circuit relay server addr if p2p-circuit addr, otherwise it's the node's actual peerId
    peerId1Bytes = bytes[7 ..< 46]
    peerId2Bytes = bytes[7 + PeerIdByteLen ..< 7 + (PeerIdByteLen * 2)]

  let ma = ?MultiAddress.init("/ip4/" & ip & "/" & protocol & "/" & $port & quic)

  return
    if peerId2Bytes != newSeq[byte](PeerIdByteLen):
      # Has circuit relay address
      let relayIdMa = ?MultiAddress.init(multiCodec("p2p"), peerId1Bytes)
      let p2pCircuitMa = ?MultiAddress.init(multiCodec("p2p-circuit"))
      let peerId = ?PeerId.init(peerId2Bytes).mapErr(x => $x)
      ok((peerId, ?(ma & relayIdMa & p2pCircuitMa).catch().mapErr(x => x.msg)))
    else:
      let peerId = ?PeerId.init(peerId1Bytes).mapErr(x => $x)
      ok((peerId, ma))
