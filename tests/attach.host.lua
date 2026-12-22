--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Loads the object arg names first, pins its maps under the root arg names next and attaches its
-- programs to the device arg names last, for the command case (see command.sh).

local loader = require("luaebpf.loader")

local object, root, device = table.unpack(arg)

local program = assert(loader.open(object))
assert(program:load(root))
assert(program:attach(root, device))

