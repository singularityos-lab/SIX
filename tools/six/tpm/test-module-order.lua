--
-- SPDX-License-Identifier: BSD-2-Clause
--

local path = assert(arg[1], "usage: flua test-module-order.lua config.lua")
local file = assert(io.open(path, "r"))
local source = file:read("*a")
file:close()

local names = {"fdescfs", "linprocfs", "linsysfs", "linux", "tmpfs"}
local expected = "load fdescfs,load linprocfs,load linsysfs,load linux,load tmpfs"

local function run(text, order, setup, fail)
	local commands = {}
	local env = {}
	local sandbox = setmetatable({}, {__index = function(_, name)
		if name ~= "table" then return _G[name] end
	end})
	sandbox.loader = {
		getenv = function(key) return env[key] end,
		printc = function() end,
		command_error = function() return "load failed" end,
	}
	sandbox.require = function(name)
		assert(name == "hook")
		return {registerType = function() end, runAll = function() end}
	end
	sandbox.print = function() end
	sandbox.cli_execute_unparsed = function(command)
		commands[#commands + 1] = command
		return command == fail and 1 or 0
	end
	sandbox.pairs = function(values)
		local position = 0
		return function()
			position = position + 1
			local key = order[position]
			if key then return key, values[key] end
		end
	end
	local config = assert(load(text, path, "t", sandbox))()
	for _, name in ipairs(names) do
		config.enableModule(name)
	end
	config.loadKernel = function() return true end
	if setup then setup(config.getModuleInfo().modules, env) end
	return config.loadelf(), table.concat(commands, ",")
end

for shift = 0, #names - 1 do
	local order = {}
	for index = 1, #names do
		order[index] = names[(index + shift - 1) % #names + 1]
	end
	local ok, commands = run(source, order)
	assert(ok and commands == expected, "module order depends on table iteration")
end

local mutant, count = source:gsub(
	"\t\twhile position > 1 and name < names%[position %- 1%] do\n" ..
	"\t\t\tnames%[position%] = names%[position %- 1%]\n" ..
	"\t\t\tposition = position %- 1\n\t\tend\n", "", 1)
assert(count == 1, "module sort is absent or ambiguous")
local _, unordered = run(mutant, {"tmpfs", "linux", "linsysfs", "linprocfs", "fdescfs"})
assert(unordered ~= expected, "test does not detect an unordered loader")

local ok, commands = run(source, names, function(modules, env)
	env.module_blacklist = "linux"
	modules.linux.force = nil
	modules.tmpfs.load = "NO"
end)
assert(ok and commands == "load fdescfs,load linprocfs,load linsysfs")

ok, commands = run(source, names, function(modules, env)
	env.module_blacklist = "linux"
	modules.fdescfs.name = "fdesc"
	modules.fdescfs.type = "elf module"
	modules.fdescfs.flags = "option=1"
	modules.fdescfs.before = "before-fdesc"
	modules.fdescfs.after = "after-fdesc"
end)
assert(ok and commands == "before-fdesc,load -t elf module fdesc option=1,after-fdesc," ..
	"load linprocfs,load linsysfs,load linux,load tmpfs")

ok, commands = run(source, names, function(modules)
	modules.linux.error = "linux-error"
end, "load linux")
assert(not ok and commands == "load fdescfs,load linprocfs,load linsysfs," ..
	"load linux,linux-error,load tmpfs")

print("SIX_LOADER_MODULE_ORDER_OK permutations=5 unordered=denied " ..
	"blacklist=preserved force=preserved callbacks=preserved " ..
	"table_library=absent proof=host-mocked")
