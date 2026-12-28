--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Kernel script of the queue case (see queue.sh).

local map   = require("bpf.map")
local event = require("tests_luaebpf.event")

local events <close> = map.queue("/sys/fs/bpf/tests_luaebpf/maps/events", event.codec)

for number = 1, event.STREAM do
	local owed = {number = number, port = event.PORT | number, delta = -number, stamp = -number, kind = number}
	local record = assert(events:pop(), "the queue ran out before record " .. number)
	for name, value in pairs(owed) do
		assert(record[name] == value, string.format("record %d holds %d as its %s", number, record[name], name))
	end
end
assert(events:pop() == nil, "the queue holds more than the stream")

