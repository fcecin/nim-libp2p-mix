# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/tables
import chronos
import libp2p/switch
import libp2p/protocols/protocol
import libp2p/stream/connection
import libp2p_mix/[exit_layer, serialization]
import ./tools/unittest
import ./utils

suite "ExitLayer":
  asyncTest "a protocol handler can unmount another protocol while it runs":
    const Codec = "/mix/test/unmount-other"
    let
      sw = createSwitch()
      other = NoReplyProtocol.new()
    defer:
      await sw.stop()

    proc handler(
        conn: Connection, proto: string
    ) {.async: (raises: [CancelledError]).} =
      await sleepAsync(10.milliseconds)
      check sw.unmount(other)
      try:
        await conn.write(@[3.byte])
      except LPStreamError:
        check false

    sw.mount(LPProtocol.new(codecs = @[Codec], handler = handler))
    sw.mount(other)

    var replies: seq[seq[byte]]
    let layer = ExitLayer.init(
      sw,
      proc(surb: SURB, message: seq[byte]) {.async: (raises: [CancelledError]).} =
        replies.add(message),
      newTable[string, DestReadBehavior](),
    )

    await layer.onMessage(Codec, @[1.byte], Hop(), @[SURB(key: @[2.byte])])
    check replies == @[@[3.byte]]
