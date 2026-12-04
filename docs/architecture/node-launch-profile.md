# macOS direct-Node validation profile: implementation contract

- **Status:** proposed backend contract; independent state/security review pending
- **Owner:** [LIBRARY-ARTIFACT-001](../roadmap/active-work.md#library-artifact-001-admit-an-importable-library-artifact-component), [#452](https://github.com/jordanhubbard/literate-ai/issues/452)
- **Decision authority:** accepted [ADR 0076](../decisions/0076-scoped-direct-node-validation.md)
- **Current behavior:** ordinary per-boundary probing remains authoritative; this document selects no profile

## Purpose and admission

ADR 0076 permits changing when the direct Node runtime is observed, subject to a
qualified closed launch-input backend. This proposed contract makes the required
inputs, owner transitions and counterexamples reviewable. It is not evidence that
the backend exists, that a particular installed Node is eligible, or that the
original two-provider SDK cell fits its unchanged BUILD grant.

The proposed backend is `macos-direct-node@1`. A separate explicit validation-policy
identity must select it. The version is an implementation proposal, not a registered
or currently accepted configuration value. Unknown selections refuse. No OS test,
executable digest, environment cleanup or detached witness may enroll a scope.
Existing manual identities, acknowledgements and default probing stay unchanged.

Admission requires one absolute, resolved native executable and no extra command
operand. The configured command, original launcher and probed runtime must identify
the same path and bytes. Wrappers, interpreters, aliases, translation/simulator
launches, unsupported Mach-O slices and unresolved loader behavior refuse before
membership. Support must be demonstrated for the actual retained native cell;
substituting an easier toolchain does not qualify that cell.

## Source boundaries to preserve

The following are separate existing owners, not an assembled closed backend:

| Existing source | Current boundary | Proposed use |
| --- | --- | --- |
| `adapters/builders/javascript.py::NodeToolchain.require_unchanged` | Brackets the original bounded probe with launcher checks | Preserve the original entry/close probe and comparison |
| `adapters/builders/javascript.py::_probe_node_command` | Fixed CommonJS eval reports execPath and two version fields; inherited CWD | Bind its exact command, parser, environment and actual CWD |
| `adapters/builders/javascript.py::controlled_node_environment` | Removes four named ambient controls and disables compile cache | Capture the actual probe projection; do not describe it as the SDK policy |
| `adapters/node_sdk_tools.py::node_sdk_tool_environment` | Separately removes all NODE_, NPM_ and LITAI_PROVIDER_ names, then disables compile cache | Preserve compiler/packer behavior and its distinct policy identity |
| `adapters/node_sdk_verifier_tool_witness.py` | Detached original binary/metadata observation, without runtime provenance or membership | Reuse only within its existing labels, byte and metadata bounds |
| `adapters/macos_loader_paths.py::MacOsLoaderPaths` | Four explicit path controls; unmodeled DYLD controls refuse | Input to a separately proven loader policy |
| `adapters/dependencies/observation.py::MacOsMachODependencyObserver` | Recursive image/link/rpath observations and native identity representations | Candidate source of facts; BOM equality is not launch-readset closure |
| `adapters/retained_sdk_runtime_context.py` | Captured SDK loader projection and guarded equivalence | Retain that independent SDK boundary |

A runtime identity probe is not compiler, packer or consumer acceptance. Their
source, declaration, module-resolution, dependency and publication checks remain
owned by their existing scopes. The new profile grants no execution permission.

## Current-source namespace counterexample

A child-free synthetic POSIX diagnostic of the original detached witness
establishes two distinct outcomes. When a substituted ancestor is observed, the
witness refuses and remains retired after restoration. When an ancestor directory
is renamed away, substituted and restored before the next check, the original file
stamp and directory device/inode/mode remain equal, its directory ctime changes,
and the detached guard accepts. No Node or inspector runs in this diagnostic.
This is the existing file witness's narrower boundary, not native SDK qualification.

A closed backend needs its own reviewed namespace-change rule and counterexamples.
Do not retrofit stricter directory-churn rules into the existing witness: its
maintained unrelated-sibling-activity behavior must remain valid. A new rule must
state its false-refusal behavior and demonstrate compatibility with the actual
cell's directory activity, rather than ignore a changing observation after enrollment.

## Required launch-input projection

The backend must construct the following bounded private projection from original
observations. It must validate it before and after the original entry probe,
freshly at every substituted intermediate boundary, and around the closing probe.
A caller-supplied dictionary or digest is not an original observation.

| Input | Required observation and drift rule |
| --- | --- |
| Native executable | Original full bytes and identity, selected native slice, device/inode/type/mode/link count/size/timestamps, executable access and relevant ACL/xattr state. Same bytes under a replaced object, restored mtime or changed launchability refuse. |
| Invocation | Exact single-token configured command, resolved launcher/runtime and matching original probe output. No PATH rediscovery, wrapper fallback or replacement probe after enrollment. |
| Environment | Exact effective mapping and its original projection-policy identity at each probe/tool seam. Capture locally; reports contain identities, not values. Any effective drift refuses. |
| CWD | Actual inherited process CWD and original directory ancestry, even though the current probe passes `cwd=None`. A stable PWD string is insufficient. No process-wide chdir may create or alter scoped membership. |
| Namespace lookup | Original path components, symlink decisions, directory edges and relevant absence observations for every non-system lookup. Entry/exit and intermediate checks must detect replacement and swap/restore. The detached tool witness's existing directory stamp alone is insufficient proof of this property. |
| Native dependencies | Selected architecture, exact load commands, recursive materialized images and all resolution choices, including earlier unsuccessful candidates and weak dependencies. A newly appearing earlier candidate must refuse. |
| Bootstrap data | Every non-system file or absence that can affect the fixed probe's startup under the selected Node build/configuration and effective environment, including applicable OpenSSL, ICU, certificate and locale/timezone selections. An environment digest does not bind the referenced bytes. |
| Inspection tools | Exact original inspector command, bytes, environment and dependencies. Enrollment may use only separately authorized bounded inspection; intermediate child-free checks cannot silently rerun an inspector. |
| OS trust facts | Architecture, OS/build and boot scope, plus reviewed identification of loader/shared-cache and system-image provenance under the trust boundary below. UUIDs and path prefixes alone do not establish immutable system provenance. |

The complete Mach-O policy must account for the selected slice's interpreter,
load-command environment, rpaths, strong/weak/lazy/reexport/upward links, cache and
on-disk resolution, and fallback/override selection. Unsupported commands or
unresolved precedence refuse. Four DYLD path settings are not an exhaustive policy.
No generic environment normalization may make an unsupported selection eligible.

An explicitly unsupported bootstrap override refuses before enrollment rather than
being dropped. Empty and absent inputs remain distinct wherever startup semantics
differ. Supporting a new control or Node build requires a reviewed policy revision
or proof under the existing exact revision; unknown inputs do not default to inert.
A successful file-access trace is a counterexample search, not proof that every
possible startup read has been enumerated.

## Operating-system trust boundary for review

The proposal trusts the running macOS kernel, native filesystem observations and
OS-enforced process/loader security services. It does not defend against a
compromised kernel or privileged falsification of those observations. System images
and dyld shared-cache bytes may be outside the materialized file set only when the
backend demonstrates their OS-managed provenance for this boot and supported build.
A file's pathname under a system directory is not that demonstration. Non-system
Homebrew, user-installed and copied libraries remain materialized mutable inputs.

The backend must state exactly which mutable OS security/loader state is entrusted
to those services, how build/boot/cache changes invalidate the scope, and which
changes are detectable at the intermediate file boundary. Gatekeeper/signing policy,
prebuilt loader sets, filesystem flags, ACLs and extended attributes must receive an
explicit disposition. They cannot disappear into an unspecified trusted-system row.
These dispositions are open review obligations, not presently established facts.

Checks are temporal observations under ADR 0076. They do not make pathname lookup
and process creation atomic, guarantee continuous custody, or prove that an
arbitrary descendant executed the observed image. The independent reviewer must
accept those limits and the precise OS trust assumptions before native qualification.
If a closed boundary cannot be established, retain ordinary probing and record that
outcome; do not weaken the backend to obtain a passing run.

## Original-owner state machine

| State | Allowed transition and required evidence |
| --- | --- |
| Unenrolled | Explicit policy selection, original current enclosing owner/grants, and a closed supported input projection may begin entry. Otherwise retain the actual ordinary identity or refuse. |
| Entering | Capture original inputs; run the original bounded probe under its existing authorization/capture/polling owners; complete capture/cleanup; revalidate inputs and all original owners. Only success may create private original membership. |
| Live | Fresh child-free launch-input checks replace only the specified repeat identity probes. Preserve every surrounding owner, grant, expiry, revocation, cancellation and process-liveness cut. |
| Closing | After all callback-bearing work, run the original closing probe; settle original streams/child cleanup; close byte/ancestry, metadata, membership and owner/grant fences before returning success. |
| Retired | Successful close or any entry/live/close failure retires the original observation. Copied, forged, foreign, reentrant and retired observations cannot reopen, renew, enroll a replacement or fall back. |

Membership belongs to the original enclosing operation and exact binding, policy,
command/input identities and original owner objects. Serializable projection data,
copyable contexts and a retained callback confer no membership. Original-owner
validation around callback-bearing work must detect an owner invalidated by a later
callback; removing one introspection child must not remove the second liveness cut.

On failure, stop publication, preserve the primary error, retire membership and
settle only original owned resources. Failed or uncertain cleanup withholds success.
No child replay, implicit observation renewal, replacement clock, larger grant,
record/capture allowance or resource registry is introduced. Retained projection
state counts against existing enclosing limits and is released at retirement.

## Review and qualification packet

Independent review must bind a concrete implementation revision and its exact
launch-input policy, not just accept this prose. Its packet must contain:

1. An exhaustive input/disposition table for the actual native cell's selected
   Node build, effective environments, CWD, Mach-O graph and startup data. Every
   trusted OS input and refused/unclosed input must have a reason and evidence.
2. Original entry/close probe and membership call paths, including authorization,
   process polling, callback reentry, output settlement, retirement and publication.
3. Frozen synthetic tests for each refusal and transition: bytes, mode, ancestors,
   restored-mtime/swap-restore, ACL/xattr/launchability, CWD/environment, loader
   precedence, weak-dependency appearance, bootstrap-data drift, forged/copy/foreign/
   reentrant/retired observations, cancellation, owner/grant loss, closing failure
   and primary-error preservation. Deliberate weakening controls must fail.
4. Default/wrapper/manual-profile compatibility and original identity tests; exact
   resource accounting before/after successful and failed scopes; no silent skips.
5. Only after that review, bounded controlled native dependency/launchability
   counterexamples and the genuine serial two-provider/root-subpath runtime/type
   cell with actual probe counts, full duration, unchanged grants and clocks.
6. Separate installed-distribution, ordinary model-backed CLI, retained-consumer,
   browser/platform and downstream acceptance. Earlier failures remain retained.

This contract does not check any parent acceptance box. The implementation,
independent review, actual native qualification and installed/cutover gates remain
open in the owning work item.

## External sources consulted

- [Node24.22.3 CLI environment documentation](https://nodejs.org/download/release/v24.22.3/docs/api/cli.html#environment-variables): startup controls include external data paths; the selected build still needs a complete analysis.
- [Apple dyld4 startup design](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/doc/dyld4.md): process configuration includes kernel launch inputs and loader policy.
- [Apple dyld process configuration source](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/DyldProcessConfig.cpp): reference for the remaining loader-policy analysis. This upstream snapshot is not proof that its exact implementation matches a selected installed OS build.
