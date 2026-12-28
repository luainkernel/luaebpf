--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Kernel script of the time case (see time.sh).

local linux = require("linux")
local map   = require("bpf.map")
local clock = require("linux.clock")

local KEY <const> = 4

local denied <close> = map.lru_hash("/sys/fs/bpf/tests_luaebpf/maps/denied", "I4", "I8")
denied[KEY] = linux.time(clock.MONOTONIC)

