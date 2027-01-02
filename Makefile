#
# SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#

CRATER ?= crater

# the kernel to compile for
KERNEL_RELEASE ?= $(shell uname -r)
MODULES_BUILD_PATH ?= /lib/modules/${KERNEL_RELEASE}/build

LUA ?= lua5.5
LUA_PATH = $(shell $(LUA) -E -e 'print(package.path:match("([^;]*)/%?%.lua;"))')
LUA_CPATH = $(shell $(LUA) -E -e 'print(package.cpath:match("([^;]*)/%?%.so;"))')
LUAEBPF_INSTALL_PATH = ${LUA_PATH}/luaebpf
BIN_INSTALL_PATH = /usr/local/bin

TESTS_INSTALL_PATH = /usr/local/share/luaebpf/tests
# tests_luaebpf, not luaebpf: a require of luaebpf.* is taken for one of the compiler's own modules
TESTS_SCRIPTS_INSTALL_PATH = /lib/modules/lua/tests_luaebpf
TESTS_SCRIPTS := $(filter-out %.bpf.lua %.host.lua,$(wildcard tests/*.lua))

RM = rm -f
MKDIR = mkdir -p -m 0755
INSTALL = install -o root -g root

# what reading and rewriting a chunk takes from lua/, printed by src/bytecode.c built as lunatic
# is and as the CLI's Lua is, so a chunk lunatic writes loads in the CLI's Lua
TABLES := bytecode/kernel.lua bytecode/host.lua
TABLES_SRCS = src/bytecode.c ${LUNATIC_LUA}/lopcodes.c

# luaebpf.loader: a C module of the CLI's Lua, built against lua/ as that Lua is, over libbpf
LOADER := loader.so
LOADER_CFLAGS = -std=gnu99 -O2 -Wall -fPIC -shared -DLUA_USE_LINUX -I${LUNATIC_LUA}

# what luaebpf.standalone reads where Lunatik is not installed: lunatic, lunatik.class, lunatik.config
# and the kernel scripts
COPIES := standalone

.PHONY: all copies clean install uninstall tests_install tests_uninstall

all: ${TABLES} ${LOADER} copies

include ${CRATER}/lunatic/Makefile

# phony, since no timestamp tells make that MODULES_BUILD_PATH names another kernel
copies: ${LUNATIC}
	"${LUA}" ${CRATER}/generator/autogen.lua "${MODULES_BUILD_PATH}" "${KERNEL_RELEASE}" "${CURDIR}/autogen" ""
	${RM} -r ${COPIES}
	${MKDIR} ${COPIES} ${COPIES}/lunatik ${COPIES}/scripts ${COPIES}/scripts/crater ${COPIES}/scripts/linux
	install -m 0755 ${LUNATIC} ${COPIES}
	install -m 0644 autogen/lunatik/config.lua ${COPIES}/lunatik
	install -m 0644 ${CRATER}/lib/crater/class.lua ${CRATER}/lib/crater/struct.lua ${COPIES}/scripts/crater
	ln -s ../scripts/crater/class.lua ${COPIES}/lunatik/class.lua
	install -m 0644 autogen/linux/*.lua ${COPIES}/scripts/linux

bytecode/kernel.lua: TABLES_CFLAGS := ${LUNATIC_CFLAGS}
bytecode/host.lua: TABLES_CFLAGS := -std=gnu99 -O2 -Wall -DLUA_USE_LINUX -I${LUNATIC_LUA}
${TABLES}: ${TABLES_SRCS} $(wildcard ${LUNATIC_LUA}/*.h)
	${MKDIR} bytecode
	${HOSTCC} ${TABLES_CFLAGS} -o $@.bin ${TABLES_SRCS}
	./$@.bin > $@
	${RM} $@.bin

${LOADER}: src/loader.c $(wildcard ${LUNATIC_LUA}/*.h)
	${HOSTCC} ${LOADER_CFLAGS} -o $@ $< -lbpf

clean:
	${RM} ${LOADER} ${LUNATIC}
	${RM} -r bytecode ${COPIES} autogen

install:
	${INSTALL} -D -m 0755 ${LOADER} ${LUA_CPATH}/luaebpf/loader.so
	${RM} -r ${LUAEBPF_INSTALL_PATH}
	${MKDIR} ${LUAEBPF_INSTALL_PATH}/bytecode ${LUAEBPF_INSTALL_PATH}/emit ${LUAEBPF_INSTALL_PATH}/lib/bpf ${LUA_PATH}/crater
	${INSTALL} -m 0644 src/*.lua ${LUAEBPF_INSTALL_PATH}
	${INSTALL} -m 0644 ${TABLES} ${LUAEBPF_INSTALL_PATH}/bytecode
	${INSTALL} -m 0644 src/emit/*.lua ${LUAEBPF_INSTALL_PATH}/emit
	${INSTALL} -m 0644 lib/*.lua ${LUAEBPF_INSTALL_PATH}/lib
	${INSTALL} -m 0644 lib/bpf/*.lua ${LUAEBPF_INSTALL_PATH}/lib/bpf
	${INSTALL} -m 0644 ${CRATER}/lib/crater/*.lua ${LUA_PATH}/crater
	cp -r --preserve=mode,links ${COPIES} ${LUAEBPF_INSTALL_PATH}
	${INSTALL} -D -m 0755 bin/luaebpf ${BIN_INSTALL_PATH}/luaebpf

uninstall:
	${RM} ${BIN_INSTALL_PATH}/luaebpf
	${RM} -r ${LUAEBPF_INSTALL_PATH} ${LUA_CPATH}/luaebpf
	[ -e ${LUA_PATH}/lunatik ] || ${RM} -r ${LUA_PATH}/crater # the lunatik command requires it too

tests_install:
	${RM} -r ${TESTS_INSTALL_PATH} ${TESTS_SCRIPTS_INSTALL_PATH}
	${MKDIR} ${TESTS_INSTALL_PATH} ${TESTS_SCRIPTS_INSTALL_PATH}
	${INSTALL} -m 0755 tests/*.sh ${TESTS_INSTALL_PATH}
	${INSTALL} -m 0644 ${CRATER}/tests/lib.sh ${TESTS_INSTALL_PATH}
	${INSTALL} -m 0644 tests/*.bpf.lua tests/*.host.lua ${TESTS_INSTALL_PATH}
	${INSTALL} -m 0644 ${TESTS_SCRIPTS} ${TESTS_SCRIPTS_INSTALL_PATH}

tests_uninstall:
	${RM} -r ${TESTS_INSTALL_PATH} ${TESTS_SCRIPTS_INSTALL_PATH}

