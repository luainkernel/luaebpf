--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- What the program file of the lpm case and its kernel script both read of its maps (see lpm.sh).

local struct = require("crater.struct")

local lpmkey = {}

lpmkey.VALUE = "I4"
lpmkey.ADDED = 5 -- what the kernel script stores under the prefix it adds

-- the kernel's struct bpf_lpm_trie_key: the length in the kernel's order, then the address as on the wire
lpmkey.ipv4 = struct{size = 8, fields = {
	{name = "len", offset = 0, size = 4, signed = false},
	{name = "addr", offset = 4, size = 4, signed = false, bigendian = true},
}}

lpmkey.ipv6 = struct{size = 20, fields = {
	{name = "len", offset = 0, size = 4, signed = false},
	{name = "hi", offset = 4, size = 8, signed = true, bigendian = true},
	{name = "lo", offset = 12, size = 8, signed = true, bigendian = true},
}}

return lpmkey

