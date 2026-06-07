# cross-process dylib injector

6 months ago I wrote [remote_call](https://github.com/andrd3v/remote_call) — a way to call any function in a remote process by hijacking thread state on arm64.

Yesterday I told [@nkhmelni](https://github.com/nkhmelni) about the idea — that instead of using opainject in my projects (like [Titanium](https://github.com/andrd3v/titanium)) I can just call `dlopen` directly through my own remote_call. No shellcode, no intermediate libraries, nothing extra. He said he wants to test it out.

This morning I woke up, opened my mac, wrote a quick example, and it just works.

The idea is dead simple:
1. Find target process PID
2. `task_for_pid` to get the mach port
3. Allocate memory in the remote process and write the dylib path there
4. Get `dlopen` address (same across all processes — shared cache)
5. `remote_call(task, dlopen, path, RTLD_NOW)` — done

No shellcode needed. `remote_call` sets registers directly via `thread_set_state` — x0/x1 for args, PC to dlopen, LR to return. The process continues running after injection like nothing happened.

## Build

```sh
xcrun clang -o inj inj.c -framework CoreFoundation
xcrun clang -o main main.c
xcrun clang -dynamiclib -framework Foundation -o d.dylib d.m
// I use `xcrun` because I have Hikari set as the default LOOOOOOOL
```

## Usage

Terminal 1:
```sh
./main
```

Terminal 2:
```sh
sudo ./inj
```

## Output

```
$ sudo ./inj
pid 40421
mach port: 2563
remote string at 0x1006cc000
dlopen at: 0x187790b30
dlopen handle: 0x73418a40
```

```
$ ./main
2026-06-07 09:05:23.927 main[40421:4870151] hello from dylib
```

## Requirements

- macOS arm64
- Run as root (or sign with `com.apple.security.cs.debugger` entitlement)
- It makes sense that this can be rewritten for iOS.
