# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, results, strutils
import std/importutils
import libp2p/[multiaddress, nameresolving/mockresolver, peerid, switch]
import libp2p_mix
import libp2p_mix/[delay_strategy, mix_protocol, sphinx]

import ../tools/[lifecycle, unittest, crypto]
import ../utils

privateAccess(MixProtocol)

const
  TestCodec = "/mix/test/dns-destination/1.0.0"
  DestinationName = "destination.example.org"
  NoIpv4Error = "no IPv4 TCP or QUIC-v1 address resolved from DNS multiaddress"

proc withName(address: MultiAddress): MultiAddress =
  ## Returns `address` with `DestinationName` in place of its IP address.
  MultiAddress.init("/dns4/" & DestinationName).get() & address[1 .. ^1].get()

proc namedInfo(node: MixProtocol): MixPubInfo =
  ## Returns the record of `node` with `DestinationName` in place of its IP address.
  var info = node.localMixPubInfo().expect("local mix info")
  info.multiAddr = info.multiAddr.withName()
  info

proc namedDestination(): MixDestination =
  ## Returns a destination outside the mix network, which has a DNS name.
  MixDestination.forwardToAddr(
    PeerId.random(rng()).expect("could not generate peerId"),
    MultiAddress.init("/dns4/" & DestinationName & "/tcp/4001").get(),
  )

proc forward(
    sender: MixProtocol, destination: MixDestination
): Future[Result[Opt[SurbSession], string]] {.
    async: (raises: [CancelledError, LPStreamError])
.} =
  await sender.anonymizeLocalProtocolSend(
    newAsyncQueue[seq[byte]](), @[1.byte], TestCodec, destination, 0
  )

suite "Destination with a DNS name":
  asyncTeardown:
    checkTrackers()

  asyncTest "a message reaches a forwarding destination":
    let nodes = await setupMixNodes(PathLength + 1)
    startAndDeferStop(nodes)
    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)
    # The other nodes have no name resolver, so the packet holds an IPv4 address.
    let resolver = MockResolver.new()
    resolver.ipResponses[(DestinationName, false)] = @["127.0.0.1"]
    nodes[0].switch.nameResolver = resolver

    let conn = nodes[0]
      .toConnection(
        MixDestination.forwardToAddr(
          destNode.peerInfo.peerId, destNode.peerInfo.addrs[0].withName()
        ),
        nrProto.codec,
      )
      .expect("could not build connection")
    defer:
      await conn.close()
    let data = @[1.byte, 2, 3]
    await conn.writeLp(data)

    let received = await nrProto.receivedMessages.get().wait(5.seconds)
    check received.data == data

  asyncTest "a service payload reaches an explicit destination":
    let nodes = await setupMixNodes(PathLength + 1)
    let destination = nodes[^1]
    let deliveries = newAsyncQueue[MixDelivery]()
    let handler: MixDeliveryHandler = proc(
        delivery: MixDelivery
    ): Future[void] {.async: (raises: [CancelledError]).} =
      await deliveries.put(delivery)
    destination.registerMixDeliveryHandler(TestCodec, handler).expect(
      "could not register Mix delivery handler"
    )
    startAndDeferStop(nodes)
    let resolver = MockResolver.new()
    resolver.ipResponses[(DestinationName, false)] = @["127.0.0.1"]
    nodes[0].switch.nameResolver = resolver
    # The sender knows no other address of the destination.
    discard nodes[0].nodePool.remove(destination.switch.peerInfo.peerId)

    let payload = @[1.byte, 2, 3]
    let sent = await nodes[0].send(destination.namedInfo(), TestCodec, payload)
    check sent.isOk
    let delivery = await deliveries.get().wait(5.seconds)
    check delivery.payload == payload

  asyncTest "a send fails when the name has no IPv4 address":
    let nodes = await setupMixNodes(PathLength + 1)
    startAndDeferStop(nodes)
    nodes[0].switch.nameResolver = MockResolver.new()
    let invalidDestBefore = errorCount("Entry", "INVALID_DEST")

    let forwarded = await nodes[0].forward(namedDestination())
    let sent = await nodes[0].send(nodes[^1].namedInfo(), TestCodec, @[1.byte])
    check:
      forwarded.errorOr("") ==
        "Failed to resolve destination multiaddress: " & NoIpv4Error
      sent.errorOr("") == "Invalid explicit Mix destination address: " & NoIpv4Error
      errorCount("Entry", "INVALID_DEST") == invalidDestBefore + 2

  asyncTest "a stop ends the sends that wait for a DNS lookup":
    # The answer can come before the stop, but too late for the sends to resume.
    for answered in [false, true]:
      # With this delay, a send that resumes cannot reach its first hop.
      let delayStrategy: DelayStrategy = FixedDelayStrategy(delay: 10_000)
      let nodes =
        await setupMixNodes(PathLength + 1, delayStrategy = Opt.some(delayStrategy))
      startAndDeferStop(nodes)
      let sender = nodes[0]
      let resolver = HoldingResolver.new()
      resolver.ipResponses[(DestinationName, false)] = @["127.0.0.1"]
      sender.switch.nameResolver = resolver

      let forwarding = sender.forward(namedDestination())
      let sending = sender.send(nodes[^1].namedInfo(), TestCodec, @[1.byte])
      check resolver.openLookups == 2
      if answered:
        resolver.answer.fire()

      await sender.stop()
      let forwarded = await forwarding.wait(2.seconds)
      let sent = await sending.wait(2.seconds)
      check:
        forwarded.errorOr("") == "anonymizeLocalProtocolSend: mix protocol has stopped"
        sent.errorOr("") == "send: mix protocol has stopped"
        resolver.openLookups == 0
        sender.ongoingLocalSends.len == 0

  asyncTest "a send makes no DNS lookup while the node does not run":
    let nodes = await setupMixNodes(2)
    let resolver = HoldingResolver.new()
    nodes[0].switch.nameResolver = resolver

    let forwarded = await nodes[0].forward(namedDestination()).wait(2.seconds)
    let sent =
      await nodes[0].send(nodes[1].namedInfo(), TestCodec, @[1.byte]).wait(2.seconds)
    check:
      forwarded.errorOr("") == "anonymizeLocalProtocolSend: mix protocol is not running"
      sent.errorOr("") == "send: mix protocol is not running"
      resolver.lookups == 0

  asyncTest "a node that leaves the pool during the DNS lookup is not on the path":
    # The path needs each of the other nodes.
    let nodes = await setupMixNodes(PathLength + 1)
    startAndDeferStop(nodes)
    let resolver = HoldingResolver.new()
    resolver.ipResponses[(DestinationName, false)] = @["127.0.0.1"]
    nodes[0].switch.nameResolver = resolver

    let forwarding = nodes[0].forward(namedDestination())
    check resolver.openLookups == 1
    discard nodes[0].nodePool.remove(nodes[1].switch.peerInfo.peerId)
    resolver.answer.fire()

    let forwarded = await forwarding.wait(5.seconds)
    check forwarded.errorOr("").startsWith(
      "Not enough mix nodes for a send (available=2,"
    )
