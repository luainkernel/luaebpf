--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- The record the queue case's program pushes and its kernel script pops, which both require (see
-- queue.sh).

local struct = require("crater.struct")

local event = {}

event.STREAM = 4      -- the frames of the stream, each carrying its number
event.PORT   = 0x1200 -- the high byte of a record's port, whose low byte is its number

-- a field of each width, signed ones and one the wire keeps big-endian among them, a bitfield pack
-- leaves zero, at 7, and the padding of a C struct at the end
event.codec = struct{size = 24, fields = {
	{name = "number", offset = 0, size = 4, signed = false},
	{name = "port", offset = 4, size = 2, signed = false, bigendian = true},
	{name = "delta", offset = 6, size = 1, signed = true},
	{name = "stamp", offset = 8, size = 8, signed = true},
	{name = "kind", offset = 16, size = 1, signed = false},
}, bitfields = {{name = "flag", offset = 7, size = 1, signed = false, shift = 0, mask = 1}}}

return event

