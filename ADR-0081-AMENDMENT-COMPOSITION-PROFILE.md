# Proposed amendment to ADR 0081: the optional `composition_profile` field

- Status: ACCEPTED as a source amendment by review (Codex, after
  3159966a2) and FOLDED into `docs/decisions/0081-covered-semantic-composition.md`
  as item 30 (historical item 13 text kept). This file remains the review
  record. The documentation authority re-pin is owed and is NOT recorded
  here (only after a full recorded drift review). Acceptance of this
  amendment is NOT A1/A2 activation approval.
- Branch: `work/test-cache-r136` (tc-r136-wt); source commits 86da54ef2 and
  a6bc695f2; counters in `tests/critical/test_tc_activation_counters.py`.
- Grants nothing. Activates nothing. No active table (registered shapes,
  reviewed profiles, TCB approvals, residual or key-purpose gates) changes.

## Historical state (preserved, still true at fc986319a..9367ea874)

ADR 0081 item 13 (Implementation status) records: "The configuration hint
reads nothing and returns no profile, so the route stays canonical." The
development-evidence configuration schema
(`literate-ai/development-evidence-configuration@1`) had no composition
profile field, and `configured_composition_profile()` returned `None`
unconditionally. That text is a correct record of that state and is not
rewritten; this amendment adds a later item.

## Amendment (proposed item 30, "Optional composition profile field")

1. **Schema.** `development-evidence.json` (`@1`) gains ONE optional field,
   `composition_profile`. It is in the loader's `optional` set next to
   `mediated_profile`. Absent or `null` means no profile (canonical). Any
   other value must be exactly one name in
   `contracts.documentation_composition.DEFINED_COMPOSITION_PROFILES`
   (today `{"documentation-authority@1"}`); anything else (unknown name,
   empty string, non-string) refuses the whole configuration with
   `development_evidence.composition_profile_invalid`. This satisfies the
   ADR's "any schema change is explicit and fails closed".
   - The schema URI is unchanged because the field is optional and absent
     means the previous behaviour; every existing configuration parses to the
     same held value plus `composition_profile = None`. Review accepted
     `@1` (it matches the `mediated_profile` extension). No forward
     compatibility is claimed: an older strict reader may reject a
     configuration that names the new field.
2. **Defined is not reviewed.** `DEFINED_COMPOSITION_PROFILES` lists names a
   configuration may NAME. Routing additionally requires the name in
   `REVIEWED_COMPOSITION_PROFILES`, which stays EMPTY. Naming a defined
   profile therefore changes nothing in source.
3. **Hint.** `configured_composition_profile()` reads only that field through
   `read_development_evidence_composition_profile` (the same bounded,
   private-guarded read as the mediated-profile bootstrap; it validates no
   key, policy or scope and grants no trust). A refusal of the configuration
   is mapped to `None` (canonical): an unknown hint means fresh execution.
   `documentation_review_route` consults the hint only for a reconciled
   `development` purpose AND a non-empty reviewed set; a `release-fresh`
   operation never reads it.
4. **Held value.** The full loader holds the validated name on
   `HeldDevelopmentEvidenceConfiguration.composition_profile`; every
   participant of a composed operation still loads and validates its own
   complete configuration under its own contract.
5. **TCB note.** `contracts.documentation_composition` is a `C_C` TCB
   module; adding `DEFINED_COMPOSITION_PROFILES` changed its bytes
   (`sha256:73863cac4a39105bfbddbccbc853fb777358746888de3cd84ef6d49e78fcba3b`).
   Any future `C_C` approval artifact must name the final reviewed bytes.
6. **Callers.** Unchanged by this amendment: `documentation-review` and (from
   8d57a1c3d, also for review) `project validate`.

## Evidence for review

`tests/critical/test_tc_activation_counters.py::CompositionProfileFieldTests`:
absent/null canonical in reader and loader; defined name held and the route
still canonical (`composition_profile_unreviewed`); five unknown values
refuse in reader and loader with the exact code; the hint maps a refusal to
`None`; a disabled or missing configuration is `None`; source sets empty.

## Who must act

The reviewer accepts or rejects this amendment (and the `@1` vs `@2`
question); a maintainer then folds it into ADR 0081 as item 30 with the
documentation-authority re-pin. The OPERATOR alone may later write a
`composition_profile` into a private configuration, and only after the
profile is reviewed.
