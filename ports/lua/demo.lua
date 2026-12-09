-- Demo script for the Lua port: run with  lua /usr/share/lua/demo.lua
print(_VERSION, "on", os.getenv("HOME") or "ospab.os")

local function fib(n) if n < 2 then return n end return fib(n - 1) + fib(n - 2) end
print("fib(24) =", fib(24))

local t = {}
for i = 1, 10 do t[#t + 1] = i * i end
print("squares:", table.concat(t, " "))
print(string.format("pi = %.6f, sqrt(2) = %.6f, 2^0.5 = %g", math.pi, math.sqrt(2), 2 ^ 0.5))
print(("hello world"):upper(), ("abc"):rep(3, "-"), #"ospab")
print(string.find("lua on ospab", "o%a+"))
print(os.time() > 1700000000, os.date("!%Y-%m-%d", 0))

local f = assert(io.open("/tmp/lua-demo.txt", "w"))
f:write("one\ntwo\nthree\n")
f:close()
for line in io.lines("/tmp/lua-demo.txt") do io.write("[", line, "] ") end
print()
os.remove("/tmp/lua-demo.txt")

local co = coroutine.wrap(function() for i = 1, 3 do coroutine.yield(i) end end)
print("coroutine:", co(), co(), co())
print(pcall(function() error("caught") end))
print(collectgarbage("count") > 0)
