# DESIGN amendment: retained historical journal in the Git admin directory (§7.5 clarification)

Scope: PROJECT-LAYOUT-001, 1.4.0. This is a narrow clarification of DESIGN.md §4.3 and §6.2 step 6 for
roots that a completed §7.3 historical recovery U protects. It resolves the conflict that
SECTION-7.3-COMPAT-DESIGN rev10 §7.5 reported. It does not edit the governing DESIGN.md.

## 1. Lines clarified (quoted from the governing DESIGN.md)

- §4.3 (line 239): "The metadata owner adopts the **same rule** for its journal:
  `(layout_metadata_directory(root) or root) / "literate-layout-migration"`, using the existing
  `_JOURNAL` name. When the journal sits under the project root rather than a Git admin directory,
  it is a reserved dot-coordinate (`.literate-layout-migration`)."
- §4.3 (line 241): "On successful completion of the envelope, the metadata owner moves its completed
  journal into `litai/.literate/history/` with its own exclusive mover. Nothing remains at the root."
- §6.2 step 6 (line 404): "Success: the owners archive their completed journals (the metadata journal
  into `litai/.literate/history/`), then the envelope record is marked completed and archived the
  same way."
- §8 row 6 (line 606): "journal at the root dot-coordinate, archived into `litai/.literate/history/`;
  nothing left at the root".

## 2. What these lines govern

These lines govern journals that the CURRENT plan's owners create and complete. "Its completed journal"
is the journal the metadata owner of that plan wrote. "Nothing remains at the root" is the
user-visible decluttering requirement for the repository root.

The historical metadata journal is different. On a root protected by a completed historical recovery
U, the journal at `<git-admin>/literate-layout-migration` was written by an earlier, authentic
producer (L3 0d6fc7b4b, L4 b887c3aec, L5a ddbd8640f or L5b e525a0b14). It is not a journal that the
fresh plan V created or completed. It holds unproven historical control members, so it is part of U's
protected set Q (compat rev3 I1-I4, rev6 §2 M1-a). Moving it would act on members whose authority
nobody can prove.

## 3. Clarification

On a root that a completed historical recovery U protects, the following rules hold.

1. **Preexisting protected Q stays, in the Git admin directory ONLY.** The historical metadata journal
   may stay at its anchored coordinate `<git-admin>/literate-layout-migration` after V, and after any
   later update, only when ALL of these hold:
   - (a) The coordination scope is `git-toplevel`, and the journal's parent directory is the Git
     administration directory itself (`layout_metadata_directory(root)`).
   - (b) The journal is not root-visible. The Git administration directory is either outside the
     project root, or it is the root's own `.git` administration entry. No working-tree path other
     than `.git` may hold it.
   - (c) It is exactly its anchored Q:
     - every row matches (kind, node, security, ctime, and the digest or the child set);
     - its complete top-level child set matches;
     - U's host anchors are present and validate.
   - (d) It is never adopted as authority. Nothing decodes it as a live journal, admits it as residue,
     or extends, renames or deletes it.
2. **V uses new, disjoint coordination.** V's own metadata journal, envelope and every successor
   journal use coordinates derived from V. They are disjoint from Q and from every candidate
   coordinate of U (compat A3).
3. **Everything V creates or completes is archived as DESIGN requires.** This covers:
   - every V-created completed journal;
   - the holding area H;
   - the candidate metadata-recovery journal.
   Each moves into `litai/.literate/history/` with its owner's exclusive mover, as §4.3 line 241 and
   §6.2 step 6 require. Nothing V-created remains in the Git administration directory or at the root.
4. **Guards hold across later updates.** Every later plan re-checks the following:
   - identity, security and the child-set rule, as I3 and rev4 §4 define them;
   - the Git-admin-only location (1a-1c);
   - the host-anchor lifetime (rev10 §3.6): U's anchors are never retired while any Q member exists.
   A later update admits an earlier V's names in protected directories only through that V's own
   witnessed record in the host state root, never by observation.
5. **The clean result.** When 1-4 hold, the committed update is a clean success: exit 0, with no
   `unresolved` entry. The retained Q is reported as `{retained, location: "git-admin", protects}`.

## 4. What this does NOT permit

- No root-visible historical leftover. A historical journal at a project-scoped coordinate (for
  example `.literate-layout-migration` or `.literate-layout-migration/journal` in a subdirectory or
  no-Git root) is NOT covered. It refuses `historical_journal_root_visible`. The historical recovery
  itself refuses `historical_coordination_scope` for those roots.
- No waiver of a target collision. A V target that equals, passes through or contains a Q member
  still refuses `retained_target_conflict` (A5).
- No general support for non-Git or Git-subdirectory historical roots.
- No exception for any journal V creates.
- Any change to Q refuses typed with a nonzero result. This covers a changed row, a foreign or missing
  child, a replaced node, a vanished anchor, or an archive or target conflict.

## 5. Per-case location (verified from the producers' own sources at their commits)

| Case | Producer | Journal coordinate | Root-visible? |
|---|---|---|---|
| L3 | 0d6fc7b4b | `layout_coordination`: git-toplevel ⇒ `layout_metadata_directory(root) / "literate-layout-migration"` (migration.py:211-226); project-scoped ⇒ root container (:230) | No for the git-toplevel authentic root. A project-scoped variant would be root-visible, so it is NOT covered and refuses typed |
| L4 | b887c3aec | same code (migration.py:211-226, :230) | as L3 |
| L5a | ddbd8640f | `_worktree(root)`: requires `layout_metadata_directory(root)` (Git `--absolute-git-dir`), same volume, the worktree toplevel (migration.py:92-110); `git_dir / _JOURNAL` (:699, :716) | No: always the Git admin directory |
| L5b | e525a0b14 | same as L3 (migration.py:210-225, :229) | as L3 |

`layout_metadata_directory` (projects.py at ddbd8640f :462-487) returns
`git rev-parse --absolute-git-dir`: the root's own `.git` or a worktree's private Git directory. The
four authentic fixtures are Git-toplevel roots (compat rev10 UNRESOLVED
`historical_coordination_scope`). In all four, the retained journal is in the Git admin directory and
not root-visible. The candidate checks this live at each archival (`require_git_admin_retention`) and
does not rely on this table.
