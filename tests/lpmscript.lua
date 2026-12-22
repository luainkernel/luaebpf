--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Kernel script of the lpm case: a run adds a prefix to each trie, and the next removes it (see lpm.sh).

local map    = require("bpf.map")
local lpmkey = require("tests_luaebpf.lpmkey")

local MAPS  <const> = "/sys/fs/bpf/tests_luaebpf/maps/"
local ADDED <const> = lpmkey.ADDED

local function toggle(name, codec, prefix)
	local networks <close> = map.lpm_trie(MAPS .. name, codec, lpmkey.VALUE)
	networks[prefix] = networks[prefix] ~= ADDED and ADDED or nil
end

toggle("networks4", lpmkey.ipv4, {len = 24, addr = 0xc6336400})                 -- 198.51.100.0/24
toggle("networks6", lpmkey.ipv6, {len = 48, hi = 0x20010db900000000, lo = 0}) -- 2001:db9::/48

