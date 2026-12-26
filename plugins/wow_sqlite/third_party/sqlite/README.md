# SQLite 3.54.1 (vendored amalgamation)

`sqlite3.c` and `sqlite3.h` are the unmodified SQLite 3.54.1 amalgamation
(`SQLITE_VERSION "3.54.1"`, `SQLITE_SOURCE_ID` recorded in the files' own
headers). SQLite is in the public domain; see the header comment at the top
of `sqlite3.h`.

- `sqlite3.c` SHA-256:
  `0c657666d819f261cc4007526ad57e1669de9949df7a8ea847aa284a2bf0ee52`
- `sqlite3.c` SHA3-256:
  `e2b869d3003b33c942b7dd7063604fbc53553e1b66609570df39b9b7b558ee81`

Both architectures compile it with `SQLITE_THREADSAFE=1`,
`SQLITE_OMIT_LOAD_EXTENSION`, `SQLITE_DQS=0`, `SQLITE_DEFAULT_MEMSTATUS=0`,
`SQLITE_ENABLE_FTS5` (and JSON1, built in by default),
`SQLITE_LIKE_DOESNT_MATCH_BLOBS`, `SQLITE_OMIT_DEPRECATED`,
`SQLITE_OMIT_SHARED_CACHE` and `SQLITE_DEFAULT_WAL_SYNCHRONOUS=1`.

The amalgamation is vendored so the build is reproducible offline; do not
edit these files in place.
