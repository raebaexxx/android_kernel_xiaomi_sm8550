#!/usr/bin/env python3
"""Check that every KSU/SUSFS symbol in System.map is covered by the
compile-time hide list in scripts/kallsyms.c.

Usage:
    scripts/check-ksu-susfs-symbols.py path/to/System.map [scripts/kallsyms.c]
    scripts/check-ksu-susfs-symbols.py --stale path/to/System.map

The matching rules mirror kallsyms.c: multi-character prefixes match any
symbol starting with them, exact entries also match the compiler-generated
".N" suffix, and suffixed entries match only "name.N" symbols.

Exit status is 1 when an uncovered KSU/SUSFS symbol is found, so the check
can run after every KernelSU-Next or SUSFS update.
"""

import re
import sys
from pathlib import Path

ARRAYS = ("ksu_susfs_prefixes", "ksu_susfs_exact", "ksu_susfs_suffixed")


def parse_arrays(path):
    text = path.read_text()
    result = {}
    for name in ARRAYS:
        m = re.search(
            r"static const char \* const " + name + r"\[\] = \{(.*?)\n\t\};",
            text,
            re.S,
        )
        if not m:
            raise SystemExit(f"array {name} not found in {path}")
        result[name] = re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))
    return result


def hidden(name, sym_type, arrays):
    for p in arrays["ksu_susfs_prefixes"]:
        if not name.startswith(p):
            continue
        if len(p) > 1:
            return True
        if (name == p or name.startswith(p + ".")) and sym_type.upper() == "B":
            return True
    for p in arrays["ksu_susfs_exact"]:
        if name == p or name.startswith(p + "."):
            return True
    for p in arrays["ksu_susfs_suffixed"]:
        if name.startswith(p + ".") and len(name) > len(p) + 1 and name[len(p) + 1].isdigit():
            return True
    return False


def main():
    args = sys.argv[1:]
    show_stale = False
    if args and args[0] == "--stale":
        show_stale = True
        args = args[1:]

    if len(args) not in (1, 2):
        raise SystemExit(__doc__)

    system_map = Path(args[0])
    kallsyms = Path(args[1]) if len(args) == 2 else Path(__file__).resolve().parent / "kallsyms.c"

    arrays = parse_arrays(kallsyms)
    syms = []
    for line in system_map.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 3:
            syms.append((parts[2], parts[1]))

    # Narrow KSU/SUSFS identifier filter. Avoid matching "checksum" via "ksu".
    candidate = re.compile(
        r"(^|_)ksu(_|$)|__ksu_|ksu_|_ksu_|ksud|kernelsu|susfs|"
        r"is_manager_|setup_selinux|allowed_for_su|always_allow|"
        r"manager_or_root|only_manager|only_root|require_load_policy_perm|"
        r"setup_ksu_cred|escape_to_root|apply_kernelsu|anon_ksu_fops",
        re.I,
    )

    covered = 0
    uncovered = []
    for name, typ in syms:
        if not candidate.search(name):
            continue
        if hidden(name, typ, arrays):
            covered += 1
        else:
            uncovered.append((name, typ))

    print(
        f"hide list: {len(arrays['ksu_susfs_prefixes'])} prefixes, "
        f"{len(arrays['ksu_susfs_exact'])} exact, "
        f"{len(arrays['ksu_susfs_suffixed'])} suffixed"
    )
    print(f"System.map: {len(syms)} symbols")
    print(
        f"KSU/SUSFS candidates: {covered + len(uncovered)}, "
        f"covered: {covered}, uncovered: {len(uncovered)}"
    )
    for name, typ in sorted(uncovered):
        print(f"  {typ} {name}")

    generic = [p for p in arrays["ksu_susfs_exact"] if not candidate.search(p)]
    exact_missed = []
    for name, typ in syms:
        for p in generic:
            if name == p or name.startswith(p + "."):
                if not hidden(name, typ, arrays):
                    exact_missed.append((name, typ, p))
                break
    print(f"generic exact-list matches not hidden: {len(exact_missed)}")
    for name, typ, p in sorted(exact_missed):
        print(f"  {typ} {name} (entry {p})")

    if show_stale:
        names = {n for n, _ in syms}
        stale = []
        for kind in ARRAYS:
            for p in arrays[kind]:
                if kind == "ksu_susfs_prefixes":
                    hit = any(n.startswith(p) for n in names)
                elif kind == "ksu_susfs_exact":
                    hit = any(n == p or n.startswith(p + ".") for n in names)
                else:
                    hit = any(n.startswith(p + ".") for n in names)
                if not hit:
                    stale.append((kind, p))
        print(f"stale hide-list entries: {len(stale)}")
        for kind, p in stale:
            print(f"  {kind}: {p}")

    return 1 if uncovered or exact_missed else 0


if __name__ == "__main__":
    sys.exit(main())
