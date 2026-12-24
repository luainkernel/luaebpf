--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the vlan case (see vlan.sh).

local tc     = require("bpf.tc")
local eth    = require("linux.eth")
local action = require("linux.tc").action

local EXPERIMENTAL <const> = eth.proto["802_EX1"] -- the frames' EtherType, ETHERTYPE in vlan.sh
local TYPE         <const> = 2 * eth.ALEN         -- where a frame with no tag in its bytes holds it
local ID           <const> = eth.HLEN             -- where the frame names the ID its tag is given

local function u16(packet, at)
	return packet:getbyte(at) << 8 | packet:getbyte(at + 1)
end

local function tagged(skb)
	local packet = skb:data()
	local kind = u16(packet, TYPE)
	local named = u16(packet, ID)
	local id = skb:vlan()
	if id and id == named and kind == EXPERIMENTAL then
		return action.OK
	end
	return action.SHOT
end

return tc.program(tagged, {default = action.SHOT})

