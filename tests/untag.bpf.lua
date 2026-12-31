--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the untag case (see untag.sh).

local tc     = require("bpf.tc")
local eth    = require("linux.eth")
local map    = require("bpf.map")
local action = require("linux.tc").action

local TYPE  <const> = 2 * eth.ALEN -- where a frame with no tag in its bytes holds its EtherType
local FRAME <const> = eth.ALEN - 1 -- the destination's last byte, which numbers the frame
local TWICE <const> = eth.ALEN - 2 -- the byte before it, 1 on a frame the program takes two tags out of
local LOCAL <const> = 0x02         -- the destination's first byte on the case's frames, on no other one
local NONE  <const> = 0xff         -- no tag, in untag.sh too

local kinds = map.hash("kinds", {key = "B", value = "I2", entries = 16})
local left  = map.hash("left", {key = "B", value = "B", entries = 16})

local function untag(skb)
	local packet = skb:data() -- taken before skb:vlan(nil), and read after it
	if packet:getbyte(0) ~= LOCAL then
		return action.OK
	end
	skb:vlan(nil)
	if packet:getbyte(TWICE) == 1 then
		skb:vlan(nil)
	end
	local frame = packet:getbyte(FRAME)
	kinds[frame] = packet:getuint16(TYPE)
	left[frame] = skb:vlan() or NONE
	return action.OK
end

return tc.program(untag, {default = action.OK})

