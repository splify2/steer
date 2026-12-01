"""Link a native fault-injection fixture, including with the Zig 0.13 driver."""
from pathlib import Path


def wrapped_fixture(run, cc, flags, sources, objects, symbols, link, output):
    wraps = ["--wrap=" + symbol for symbol in symbols]
    if not any(Path(word).name == "zig" for word in cc):
        run(cc + flags + sources + objects + ["-Wl," + flag for flag in wraps]
            + link + ["-o", str(output)])
        return

    # Zig 0.13 rejects --wrap before invoking its linker. Use the builder's
    # native binutils for symbol interposition only; Zig still supplies libc,
    # its runtime and the final link. Include the archive in the wrapped group.
    compiled = []
    for i, source in enumerate(sources):
        obj = str(output.with_suffix(f".{i}.o"))
        run(cc + flags + ["-c", source, "-o", obj])
        compiled.append(obj)
    combined = str(output.with_suffix(".wrapped.o"))
    run(["ld", "-r", *wraps, *compiled, *objects, "-o", combined])
    run(cc + flags + [combined] + link + ["-o", str(output)])
