# Explicit scale limits for retained catalogs

Issue [#234](https://github.com/jordanhubbard/literate-ai/issues/234) requires
complete retained src and ports trees to fit canonical catalogs. Raising global
limits would expand resource exposure for every project. Instead the current v2
project definition optionally declares an exact, versioned `scale_limits` object:

```json
"scale_limits": {
  "schema": "literate-ai/project-scale-limits@1",
  "pinned_input_files": 500000,
  "pinned_input_total_bytes": 1073741824,
  "catalog_files": 200000,
  "catalog_entries": 1000000,
  "catalog_total_bytes": 1073741824
}
```

This is project authority, included in the project identity and captured manifest.
It is not a command-line exemption or a worker environment override. Absent policy
preserves existing serialization and limits: 1,024 pinned files, 4,096 catalog
files, 16,384 traversed entries and 64 MiB aggregate bytes. A closure still reads
at most 2 MiB per file. Documentation, path, depth, symlink, retained ownership,
asset and provider bounds remain independent. Catalog Component and Flavor
traversals each retain their own budget as before.

All five limits are required integers; booleans and unknown fields are rejected.
File ceilings cannot exceed 1,000,000, entries cannot exceed 4,000,000, and either
aggregate-byte ceiling cannot exceed 4 GiB or be less than 2 MiB. Catalog entries
must cover the declared catalog file count. Small positive file/entry limits may
also tighten a project. Reaching a limit is valid; exceeding it refuses with a
named failure and observed/allowed values. Neither an enlarged file count nor an
enlarged byte budget disables the other bounds.

Catalog load, membership revalidation, lock planning, lock input capture and
project validation consume the same declared policy. Pinned-input forks retain
their budgets. Exact byte custody, changed-manifest refusal and independent
acceptance remain required. Running byte accounting avoids a quadratic rescan
for each admitted file and preserves duplicate-file accounting.

The legacy v1 reader and frozen v1 schema do not admit this authority. Current v2
projects opt in through an authored manifest change; older runtimes that reject
unknown fields require a framework upgrade before consuming it. No framework-wide
increase or silent downstream manifest migration is performed.

Synthetic large-catalog tests prove bounds and code paths, not native FreeBSD
qualification. Issue #234 remains open until a real retained FreeBSD tree has
measured load time, peak memory, lock resolution, project validation and
`litai verify`, with exact source and runtime evidence. Input ownership and test
receipt failures remain failures during that measurement.

## Explicit documentation byte budget

Documentation roots keep their own default bounds: 1,024 files, 4,096 traversed
entries, 16 MiB per file, 1,024 UTF-8 path bytes, 32 path components and a 64 MiB
aggregate, with symbolic links refused. A project whose reviewed documentation
legitimately carries more literate media (for example editable decks and their
rendered PDFs) may declare one finite, project-scoped aggregate budget instead of
raising the framework-wide ceiling:

```json
"documentation_limits": {
  "schema": "literate-ai/project-documentation-limits@1",
  "total_bytes": 134217728
}
```

`total_bytes` is a required integer from 2 MiB through 1 GiB inclusive; booleans,
floats, strings, zero, negatives, values outside that range and unknown fields are
refused. The object replaces only the aggregate documentation-byte ceiling. It
does not change the per-file, file-count, entry-count, path-length, depth or
no-follow checks, does not exclude, move or skip any asset, and does not alter
`scale_limits`. Every admitted documentation file is still read, hashed and bound
into the documentation authority review.

Reaching the declared budget is valid; one byte beyond it refuses with
`project.documentation_limit`. A project that omits `documentation_limits` keeps
the 64 MiB default, and its manifest serialization and project identity are
byte-identical to a manifest written before this field existed. Declaring the
object is an authored manifest change: it alters the project identity and so
makes the documentation authority review stale until it is recorded again. The
legacy v1 reader does not admit this authority.

Documentation enumeration and project validation's documentation capture consume
the same declared budget; validation's pinned capture continues to reserve one
additional per-file allowance for the onboarding skill.
