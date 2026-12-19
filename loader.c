/*
* SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
* SPDX-License-Identifier: MIT OR GPL-2.0-only
*/

/*
* luaebpf.loader: the libbpf half of `lunatik run`, a C module of the CLI's Lua. It opens a
* script's compiled program, pins the maps the program declares under the script's root, attaches
* every program to a device and pins each link, which keeps the program attached once the command
* has exited, attaches the program a running script's link holds to another device, and reads back
* an entry of a pinned map. Every function answers nil and a message rather than raising, so the
* CLI decides what to undo.
*/

#include <errno.h>
#include <net/if.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <lua.h>
#include <lauxlib.h>

/* below 1.0 a failed call answers an error pointer by default, which every NULL check here misses */
#if LIBBPF_MAJOR_VERSION < 1
#error "luaebpf.loader needs libbpf 1.0"
#endif

#define LUALOADER_OBJECT	"luaebpf.loader"

/* the verifier's log of a rejected program, which the CLI prints as the error */
#define LUALOADER_LOGSIZE	(1 << 16)

/* bpffs refuses a dot in a name (bpf_lookup), and a map name is a C identifier, so a hyphen tells
 * a link's pin from a map's; a program's name holds no hyphen, so the first one ends it, and the
 * device's name follows it */
#define LUALOADER_LINK		"%s/%s-%s-link"

/* the section the compiler lays the line of each place a stop counts at in, whose map is pinned
 * beside the map of the counts under a name of a link's kind */
#define LUALOADER_PLACES	".data.luaebpf_errors"
#define LUALOADER_LINES		"%s/luaebpf_errors-lines"

#define LUALOADER_TCX		"tcx/"

/* the "tcx/" sections are libbpf 1.3.0 */
#define LUALOADER_HASTCX	(LIBBPF_MAJOR_VERSION > 1 || \
	(LIBBPF_MAJOR_VERSION == 1 && LIBBPF_MINOR_VERSION >= 3))

typedef struct lualoader_s {
	struct bpf_object *object;
	char log[LUALOADER_LOGSIZE];
} lualoader_t;

static int lualoader_fail(lua_State *L, const char *format, ...)
{
	va_list args;

	lua_pushnil(L);
	va_start(args, format);
	lua_pushvfstring(L, format, args);
	va_end(args);
	return 2;
}

/* libbpf answers codes of its own above 4000, which strerror does not know */
static const char *lualoader_strerror(int err)
{
	static char message[128];

	libbpf_strerror(err, message, sizeof(message));
	return message;
}

static inline int lualoader_istcx(const struct bpf_program *program)
{
	return strncmp(bpf_program__section_name(program), LUALOADER_TCX, strlen(LUALOADER_TCX)) == 0;
}

static int lualoader_open(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	lualoader_t *loader = lua_newuserdatauv(L, sizeof(lualoader_t), 0);
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kernel_log_buf = loader->log,
		.kernel_log_size = sizeof(loader->log));
	struct bpf_program *program;

	loader->object = NULL; /* the metatable arms __gc before the open answers */
	loader->log[0] = '\0';
	luaL_setmetatable(L, LUALOADER_OBJECT);
	loader->object = bpf_object__open_file(path, &opts);
	if (loader->object == NULL)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	/* below 1.3.0 libbpf reads no program type from the section, and the load fails with EINVAL */
	bpf_object__for_each_program(program, loader->object)
		if (!LUALOADER_HASTCX && lualoader_istcx(program))
			return lualoader_fail(L, "tcx needs libbpf 1.3.0");
	return 1;
}

static int lualoader_gc(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);

	bpf_object__close(loader->object);
	return 0;
}

static int lualoader_load(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	struct bpf_map *lines = bpf_object__find_map_by_name(loader->object, LUALOADER_PLACES);
	struct bpf_map *map;

	/* the emitter writes no pinning attribute, so pin_root_path would reach no map */
	bpf_object__for_each_map(map, loader->object) {
		const char *path;

		if (map == lines)
			path = lua_pushfstring(L, LUALOADER_LINES, root);
		/* .data, which no script opens, and whose dotted name bpffs refuses */
		else if (bpf_map__is_internal(map))
			continue;
		else
			path = lua_pushfstring(L, "%s/%s", root, bpf_map__name(map));
		if (bpf_map__set_pin_path(map, path) != 0)
			return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(errno));
		lua_pop(L, 1);
	}
	/* with a buffer and no log level, libbpf retries a failed load verbosely into the buffer */
	if (bpf_object__load(loader->object) != 0)
		return lualoader_fail(L, "%s", loader->log[0] != '\0' ? loader->log : lualoader_strerror(errno));
	lua_pushboolean(L, 1);
	return 1;
}

/* the index of the device the argument names, and its name as a link's pin spells it, each dot a
 * percent: bpffs refuses a dot, and a device's final name holds no percent (__dev_alloc_name) */
static unsigned int lualoader_device(lua_State *L, int arg)
{
	const char *device = luaL_checkstring(L, arg);

	luaL_gsub(L, device, ".", "%");
	return if_nametoindex(device);
}

/* links the program to the device and pins the link, which keeps the program attached once the
 * command has exited: 0, or 2 with nil and the message pushed */
static int lualoader_link(lua_State *L, int program, enum bpf_attach_type type, const char *name,
	const char *root, const char *device, int ifindex)
{
	const char *path = lua_pushfstring(L, LUALOADER_LINK, root, name, device);
	int link = bpf_link_create(program, ifindex, type, NULL);
	int err;

	if (link < 0)
		return lualoader_fail(L, "couldn't attach %s: %s", name, lualoader_strerror(link));
	err = bpf_obj_pin(link, path);
	close(link); /* its pin holds the link, or the close detaches it */
	if (err != 0)
		return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(err));
	lua_pop(L, 1);
	return 0;
}

static int lualoader_attach(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	unsigned int ifindex = lualoader_device(L, 3);
	const char *device = lua_tostring(L, -1);
	struct bpf_program *program;

	if (ifindex == 0)
		return lualoader_fail(L, "couldn't find device %s", lua_tostring(L, 3));
	bpf_object__for_each_program(program, loader->object)
		if (lualoader_link(L, bpf_program__fd(program), bpf_program__expected_attach_type(program),
			bpf_program__name(program), root, device, (int)ifindex) != 0)
			return 2;
	lua_pushboolean(L, 1);
	return 1;
}

/* links the program of the link pinned at the path to the device, in that link's direction, and
 * pins the new link beside it, so the device runs a running script's program over its maps */
static int lualoader_relink(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	const char *entry = strrchr(path, '/');
	unsigned int ifindex = lualoader_device(L, 2);
	const char *device = lua_tostring(L, -1);
	struct bpf_link_info info;
	__u32 size = sizeof(info);
	int link, err, program, ret;

	luaL_argcheck(L, entry != NULL, 1, "not a pin's path");
	if (ifindex == 0)
		return lualoader_fail(L, "couldn't find device %s", lua_tostring(L, 2));
	if ((link = bpf_obj_get(path)) < 0)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	memset(&info, 0, sizeof(info));
	err = bpf_obj_get_info_by_fd(link, &info, &size);
	close(link);
	if (err != 0)
		return lualoader_fail(L, "couldn't read %s: %s", path, lualoader_strerror(err));
	lua_pushlstring(L, path, entry - path); /* the root */
	lua_pushlstring(L, entry + 1, strcspn(entry + 1, "-")); /* the program, whose name holds no hyphen */
	if ((program = bpf_prog_get_fd_by_id(info.prog_id)) < 0)
		return lualoader_fail(L, "couldn't open the program of %s: %s", path, lualoader_strerror(errno));
	/* a tcx link's attach type sits where a netns link's does, and the host's uapi may predate tcx */
	ret = lualoader_link(L, program, info.type == BPF_LINK_TYPE_XDP ? BPF_XDP : info.netns.attach_type,
		lua_tostring(L, -1), lua_tostring(L, -2), device, (int)ifindex);
	close(program);
	if (ret != 0)
		return ret;
	lua_pushboolean(L, 1);
	return 1;
}

/* the release an unlinked pin leaves detaches from a work item (bpf_link_put), this in the call */
static int lualoader_detach(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	struct bpf_link *link = bpf_link__open(path);
	int err;

	if (link == NULL)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	err = bpf_link__detach(link);
	bpf_link__destroy(link);
	if (err != 0)
		return lualoader_fail(L, "couldn't detach %s: %s", path, lualoader_strerror(err));
	lua_pushboolean(L, 1);
	return 1;
}

static inline int lualoader_ispercpu(__u32 type)
{
	return type == BPF_MAP_TYPE_PERCPU_ARRAY || type == BPF_MAP_TYPE_PERCPU_HASH ||
		type == BPF_MAP_TYPE_LRU_PERCPU_HASH || type == BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE;
}

/* nil, the message and the error number, as io.open answers, which tells a path that pins nothing */
static int lualoader_failerrno(lua_State *L, const char *format, const char *path, int err)
{
	lualoader_fail(L, format, path, lualoader_strerror(err));
	lua_pushinteger(L, err);
	return 3;
}

/* the bytes of the entry at the index of the map, or a sequence of each possible CPU's */
static int lualoader_entry(lua_State *L, int map, const char *path, __u32 index)
{
	struct bpf_map_info info;
	__u32 size = sizeof(info);
	int ncpus = 1, percpu, cpu;
	size_t stride;
	char *value;

	memset(&info, 0, sizeof(info));
	if (bpf_obj_get_info_by_fd(map, &info, &size) != 0)
		return lualoader_failerrno(L, "couldn't read %s: %s", path, errno);
	percpu = lualoader_ispercpu(info.type);
	if (percpu && (ncpus = libbpf_num_possible_cpus()) < 0)
		return lualoader_failerrno(L, "couldn't count the CPUs of %s: %s", path, -ncpus);
	/* round_up(value_size, 8), as bpf_map_value_size @ kernel/bpf/syscall.c spaces the CPUs' values */
	stride = percpu ? (info.value_size + 7) & ~7U : info.value_size;
	value = lua_newuserdatauv(L, stride * ncpus, 0);
	if (bpf_map_lookup_elem(map, &index, value) != 0)
		return lualoader_failerrno(L, "couldn't read %s: %s", path, errno);
	if (!percpu) {
		lua_pushlstring(L, value, info.value_size);
		return 1;
	}
	lua_createtable(L, ncpus, 0);
	for (cpu = 0; cpu < ncpus; cpu++) {
		lua_pushlstring(L, value + stride * cpu, info.value_size);
		lua_rawseti(L, -2, cpu + 1);
	}
	return 1;
}

static int lualoader_lookup(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	__u32 index = (__u32)luaL_checkinteger(L, 2);
	int map = bpf_obj_get(path), ret;

	if (map < 0)
		return lualoader_failerrno(L, "couldn't open %s: %s", path, errno);
	ret = lualoader_entry(L, map, path, index);
	close(map);
	return ret;
}

static const luaL_Reg lualoader_mt[] = {
	{"load", lualoader_load},
	{"attach", lualoader_attach},
	{"__gc", lualoader_gc},
	{NULL, NULL}
};

static const luaL_Reg lualoader_lib[] = {
	{"open", lualoader_open},
	{"attach", lualoader_relink},
	{"detach", lualoader_detach},
	{"lookup", lualoader_lookup},
	{NULL, NULL}
};

int luaopen_luaebpf_loader(lua_State *L)
{
	luaL_newmetatable(L, LUALOADER_OBJECT);
	luaL_setfuncs(L, lualoader_mt, 0);
	lua_pushvalue(L, -1);
	lua_setfield(L, -2, "__index");
	lua_pop(L, 1);
	luaL_newlib(L, lualoader_lib);
	return 1;
}

