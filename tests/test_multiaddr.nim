# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, results, strutils
import libp2p_mix/[serialization, multiaddr]
import libp2p/[peerid, multiaddress, nameresolving/mockresolver]
import libp2p/nameresolving/nameresolver
import ./tools/[unittest, crypto]

template maddr(ma: string): MultiAddress =
  MultiAddress.init(ma).tryGet()

proc maddrConversionShouldFail(ma: string, msg: string) =
  test msg:
    let peerId = PeerId.random(rng()).expect("could not generate peerId")
    let ma = MultiAddress.init(ma).expect("could not initialize multiaddr")
    check:
      multiAddrToBytes(peerId, ma).isErr

suite "Utils tests":
  test "multiaddress conversion":
    let multiAddrs = [
      "/ip4/0.0.0.0/tcp/4242", "/ip4/10.0.0.1/tcp/1234",
      "/ip4/192.168.1.1/udp/8080/quic-v1",
      "/ip4/10.0.0.1/tcp/1234/p2p/16Uiu2HAmDHw4mwBdEjxjJPhrt8Eq1kvDjXAuwkqCmhNiz363AFV2/p2p-circuit",
      "/ip4/10.0.0.1/udp/1234/quic-v1/p2p/16Uiu2HAmDHw4mwBdEjxjJPhrt8Eq1kvDjXAuwkqCmhNiz363AFV2/p2p-circuit",
    ]

    for multiAddr in multiAddrs:
      let
        ma = maddr(multiAddr)
        peerId = PeerId.random(rng()).expect("could not generate peerId")
        multiAddrBytes = multiAddrToBytes(peerId, ma).expect("conversion failed")

      check multiAddrBytes.len == AddrSize

      let (dPeerId, deserializedMa) =
        bytesToMultiAddr(multiAddrBytes).expect("conversion failed")

      check:
        deserializedMa == ma
        dPeerId == peerId

  maddrConversionShouldFail("/ip4/0.0.0.0/tcp/4242/quic-v1/", "invalid protocol")

  maddrConversionShouldFail("/ip4/0.0.0.0", "invalid multiaddress format")

  maddrConversionShouldFail(
    "/ip4/0.0.0.0/tcp/4242/p2p-circuit", "invalid multiaddress format circuit relay"
  )

  maddrConversionShouldFail(
    "/ip4/0.0.0.0/tcp/4242/p2p/QmcycySVeRSftFQGM392xCqDh6UUbhSU9ykNpxrFBPX3gJ/p2p-circuit",
    "invalid peerId in circuit relay addr",
  )

  test "invalid address length":
    let invalidBytes = newSeq[byte](AddrSize - 1)
    check:
      bytesToMultiAddr(invalidBytes).isErr

type NoFamilyResolver = ref object of NameResolver
  ## Answers with an address of no IP family, which makes libp2p raise a `MaError`.

method resolveIp(
    self: NoFamilyResolver, address: string, port: Port, domain = Domain.AF_UNSPEC
): Future[seq[TransportAddress]] {.
    async: (raises: [CancelledError, TransportAddressError])
.} =
  @[TransportAddress()]

suite "resolveMultiAddr":
  const
    RelaySuffix =
      "/p2p/16Uiu2HAmDHw4mwBdEjxjJPhrt8Eq1kvDjXAuwkqCmhNiz363AFV2/p2p-circuit"
    NoIpv4Error = "no IPv4 TCP or QUIC-v1 address resolved from DNS multiaddress"

  asyncTest "an IPv4 address stays the same and needs no name resolver":
    for address in [
      "/ip4/10.0.0.1/tcp/1234",
      "/ip4/192.168.1.1/udp/8080/quic-v1",
      "/ip4/10.0.0.1/tcp/1234" & RelaySuffix,
      "/ip4/10.0.0.1/udp/1234/quic-v1" & RelaySuffix,
    ]:
      let resolved = await resolveMultiAddr(maddr(address), nil)
      check resolved.expect("resolved address") == maddr(address)

  asyncTest "a relay route with a DNS name becomes an IPv4 relay route":
    let
      resolver = MockResolver.new()
      peerId = PeerId.random(rng()).expect("could not generate peerId")
    resolver.ipResponses[("relay.example.org", false)] = @["203.0.113.7"]

    for transport in ["/tcp/4001", "/udp/4001/quic-v1"]:
      let named = maddr("/dns4/relay.example.org" & transport & RelaySuffix)
      let resolved =
        (await resolveMultiAddr(named, resolver)).expect("resolved address")
      check resolved == maddr("/ip4/203.0.113.7" & transport & RelaySuffix)

      let hop = multiAddrToBytes(peerId, resolved).expect("conversion failed")
      let (hopPeerId, hopAddress) = bytesToMultiAddr(hop).expect("conversion failed")
      check:
        hopPeerId == peerId
        hopAddress == resolved

  asyncTest "a name with IPv6 and IPv4 addresses gives the first IPv4 address":
    let resolver = MockResolver.new()
    # `MockResolver` answers in the order of this list, so each family is first once.
    for answer in [
      @["2001:db8::7", "203.0.113.7", "203.0.113.8"],
      @["203.0.113.7", "2001:db8::7", "203.0.113.8"],
    ]:
      resolver.ipResponses[("dual.example.org", false)] = answer
      let resolved =
        await resolveMultiAddr(maddr("/dns/dual.example.org/tcp/4001"), resolver)
      check resolved.expect("resolved address") == maddr("/ip4/203.0.113.7/tcp/4001")

  asyncTest "a name with only an IPv6 address fails":
    let resolver = MockResolver.new()
    resolver.ipResponses[("ipv6.example.org", true)] = @["2001:db8::7"]
    for protocol in ["/dns", "/dns6"]:
      let resolved =
        await resolveMultiAddr(maddr(protocol & "/ipv6.example.org/tcp/4001"), resolver)
      check resolved.errorOr("") == NoIpv4Error

  asyncTest "a name with no DNS record fails":
    let resolved = await resolveMultiAddr(
      maddr("/dns4/unknown.example.org/tcp/4001"), MockResolver.new()
    )
    check resolved.errorOr("") == NoIpv4Error

  asyncTest "a DNS address with a transport that a hop cannot hold fails":
    let resolver = MockResolver.new()
    resolver.ipResponses[("relay.example.org", false)] = @["203.0.113.7"]
    for transport in ["/udp/4001", "/tcp/443/wss"]:
      let resolved =
        await resolveMultiAddr(maddr("/dns4/relay.example.org" & transport), resolver)
      check resolved.errorOr("") == NoIpv4Error

  asyncTest "a DNS address with no name resolver fails":
    let resolved =
      await resolveMultiAddr(maddr("/dns4/relay.example.org/tcp/4001"), nil)
    check resolved.errorOr("") == "no name resolver configured for DNS multiaddress"

  asyncTest "an error of the name resolver becomes an error result":
    let badRecord = MockResolver.new()
    badRecord.ipResponses[("relay.example.org", false)] = @["not an IP address"]
    for resolver in [NameResolver(badRecord), NoFamilyResolver()]:
      let resolved =
        await resolveMultiAddr(maddr("/dns4/relay.example.org/tcp/4001"), resolver)
      check resolved.errorOr("").startsWith("could not resolve DNS multiaddress: ")
