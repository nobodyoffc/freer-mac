# Release Sync — spec

After a GitHub release, Release Sync publishes or updates the protocols, codes,
apps and works (texts, images, sounds, videos) that changed, signed by the
session's identity. It lives in the Mac
app's sidebar, under Tools below SSH (Release Sync). Its logic is in FCDomain (`ReleaseSync/`) and is
covered by `FCDomainTests/ReleaseSync`.

**The rules are FVEP11 Release** (`Freeverse/Protocols/FVEP/FVEP11V1_Release.md`):
DIDs, the code archive, the PID row, identity across versions, links,
`home` keys and the manifest format. Where this file and FVEP11 differ,
FVEP11 wins; this file describes how Freer for macOS implements it (the UI,
review, pending, approval, the run log).

The same file is kept in `FreerForMac/RELEASE_SYNC_SPEC.md` and
`Freeverse/RELEASE_SYNC_SPEC.md`. Change both together. Any other client that
carves these registrations must produce the same DIDs from the same manifest.

Status: implemented on branch `release-sync`, 2026-10-08. Not carved yet.

## Rules

1. **Identity.** An entity's on-chain id (`pid`, `codeId`, `aid`) is the txid
   of its `publish` and never changes. A new version is an `update` of the
   same id, with a new DID. A higher `V<n>` of a protocol document updates
   the same pid.
2. **DID** = double SHA-256 of the entity's bytes, lowercase hex, in byte
   order (not reversed like a txid):
   - protocol: the `.md` file, as carved (see rule 6);
   - code: the module's source archive ([Code archive](#code-archive));
   - app: the release asset; one `downloads` entry per app.
3. **`home`** is a `Map<String,String>` for all three (FEIP1V7 and FEIP2V7 fixed
   on 2026-10-08). Release Sync sets:
   - protocol `src` = the GitHub blob URL on the clone's current branch;
   - code `src` = the tree URL at the tag, and `zip` = the archive asset URL;
   - app `src` = the release page.

   Keys already on chain are kept.
4. **Order:** protocols, then codes, then apps. A txid is known when the carve
   is broadcast, so a code can reference a pid carved moments earlier.
5. **Granularity:**
   - Freeverse: one Code per Maven leaf module, one App per release jar/war.
     FC-JDK-all.jar is a library, not an app.
   - FreerForMac, Freer (Android), FreeverseExplorer: one Code for the whole
     repo, one App.
6. **The PID row.** A `publish` leaves the Summary table's `|PID||` empty. An
   `update` writes the pid into that row **before** hashing, so the carved
   DID is of a document that names its own id. The edited files are left in
   the working tree for the user to commit. A document whose only difference
   from the chain is that its PID row is still empty counts as unchanged.
   **The member list** (FVEP11 2.5). A root (`sn` 0) whose `## <TYPE> List`
   table has `PID` and `DID` columns pins its family. It is planned after its
   members and carved after them, whatever its place in the list:
   - `Ver`, `Status`, `PID` and `DID` are filled in from the members' records as they
     stand when the root is carved: the new DID of a member carved in this
     run, the old one of a member whose update was skipped or failed. A member
     never published has no PID, so the root fails and nothing is written.
   - The members are the signer's active records of that type, those in no
     scanned repo included. Each must have a row, by `SN`; a missing or
     unknown one is reported under Needs attention and fixed by hand, since
     the other columns are the author's.
   - A stopped or closed member keeps its row, with that `Status`. If it has
     no row, none is asked for. Of several closed records with one `SN`, the
     row keeps the one whose PID it names.
   - Selecting a member selects its root, and deselecting the root deselects
     its members. If the root is skipped in review or fails after a member
     went out, the run says so, and the next scan offers the root again.
   - The filled-in document is left in the working tree to commit. If it is
     not committed, the root still compares as unchanged.
7. **DISK.** Every `.md`, every code archive, every app's release asset and
   every work's file is first copied into the app's
   own file store and registered as a HAT in the signer's Files. An app asset,
   or a work file the scan did not download, is downloaded when its record is
   carved, refused unless it hashes to the scanned DID, and the download is
   removed once stored. An app or work entry may name `"local"`, where this Mac
   keeps a copy (relative to the repo root; `{name}` is the asset's name, `*`
   matches in the last part, e.g. `build/release/Freer-*.apk`): the newest
   matching file that hashes to the DID is stored instead of a download.
   `local` is never carved. It is then
   carved onto DISK unencrypted and permanently (`HatSyncService.uploadRaw`,
   `permanent: true`), so anyone can fetch it by the DID on chain. A DID that
   DISK already holds permanently is not uploaded again.
8. **GitHub.** A code's zip already on the release is used as it is and
   never replaced: the asset the code's `asset` pattern names, else
   `<name>-<tag>.zip`. It is downloaded and must hold exactly the tagged
   files (same paths, CRCs and sizes; the top folder may differ). Its bytes
   go onto DISK and its DID is carved, so the release's signed DID list
   stays true. A zip that holds other files fails that code and is left
   alone; so does a pattern matching two assets, or a release whose assets
   cannot be listed. Only when the release has no such zip is the
   archive built here uploaded as `<name>-<tag>.zip`. (Before 2026-12-12 the
   run always uploaded with `--clobber`, which replaced signed zips with
   the same files at a different DID.) App DIDs come from
   GitHub's SHA-256 asset digest (the double hash is the SHA-256 of the
   single one), so nothing has to be downloaded. An asset without a digest
   is downloaded and hashed instead.
9. **At most 20 unconfirmed carves.** At 20, the run polls every 30 s until
   records have absorbed their carves (publish: the record exists; update:
   its `lastTxId` is the carve's txid).
10. **Approval.** Each carve goes through the wallet's usual approval, like
    any other carve. With "confirm before signing" on, the transaction dialog
    shows each one before it is signed and broadcast, and declining one skips
    it (its dependants fail as unresolved). With the setting off, carves go
    out without a dialog. A carve from a nobody FID is always shown
    (NOBODY_SPEC.md).
11. **Signer.** Records are matched against the registry of the session's live
    FID, and only that FID can update them. The Freeverse protocols on chain
    belong to `FJYN3D7x4yiLF692WUAe7Vfo2nQpYDNrC7`. Under any other FID, every
    entity would be a new publish.

## Review before carving

"Review each record before carving" (on by default, remembered) opens the
existing Publish or Update sheet for each carve, in review mode, before
anything is written, uploaded or signed. The sheet does not carve; it
returns the fields, and the run carves them through the usual approval.

- **Carve:** carve the shown fields. **Skip:** leave the record out; nothing
  is written to its document, DISK or GitHub. Records that link to a
  skipped publish fail as unresolved; a skipped update leaves its existing
  id usable. **Stop Run:** end the run.
- **One sheet for the run.** The review sheet stays open from the first
  record to the last. After Carve it shows what the carve is doing (storing
  on DISK, uploading to GitHub, signing and broadcasting, waiting for a
  block). The approval dialog is its own window and opens on top. Each
  review page starts with how the previous record went (carved with its
  txid, skipped, or failed with the reason) and "Record n of N". Stop Run
  during a carve stops after that carve, so a broadcast is never left in
  doubt; during a wait for a block it stops at once.
- **Locked fields** come from the repo:
  - protocol: name, type, sn, ver, lang, desc, DID (all from the .md);
  - code: name, ver, DID;
  - app: stdName, ver, downloads.

  To change them, change the repo and scan again.
- **Code and app edits** to desc, langs, types, localNames and the
  protocol/code links are written back to the repo's
  `freeverse-release.json` after the carve. Only fields changed in review
  are written, so a description clipped to fit is never written back. A
  link offered from the manifest keeps its name (`FEIP1`); one added by id
  is stored as the raw 64-hex id. The file is re-encoded (pretty-printed)
  when written.
- `home`, `waiters`, `preDid` and services are not in the manifest; edits to
  them live on chain and are carried into later updates. `home.src` and
  `home.zip` are regenerated each release.

## Repo manifest: `freeverse-release.json`

There is one manifest at each repo root. It records only what cannot be
inferred from the tree.

```json
{
  "github": "nobodyoffc/Freeverse",
  "protocolDirs": ["Protocols"],
  "codes": [
    { "name": "FC-JDK", "path": "FC-JDK", "langs": ["Java"], "desc": "…",
      "protocols": ["FEIP0", "FUDP0"] }
  ],
  "apps": [
    { "stdName": "FapiServer", "asset": "FapiServer.jar", "os": "java",
      "types": ["server"], "desc": "…", "localNames": { "en": "…" },
      "codes": ["FC-JDK"], "protocols": ["FAPI0"] }
  ]
}
```

- A protocol or code reference may also be a raw 64-hex id.
- A protocol reference is `<TYPE><SN>` (`FEIP1`). It resolves to this run's
  record of that type and sn, or to the signer's on-chain record.
- A code reference is a code `name`, optionally `<repo>/<name>`. It resolves
  to this run's code, or to the signer's on-chain code.
- `asset` may use `*` (`Freer-*.dmg`).
- A code's optional `asset` names its source zip on the release when that is
  not `<name>-<tag>.zip` (`"name": "Freer for Android", "asset": "Freer-v*.zip"`).
- `"path": "."` makes the whole repo one code.
- A manifest change (desc, langs, types, links) is itself a reason to update
  a code or app.

## Protocol documents

A protocol document is any file under `protocolDirs` named
`<TYPE><SN>V<VER>_<Name>.md`. Fields are read as the retired Java
`PublishProtocols` CLI read them:

- **Summary table:** the first pipe table under `## Summary`. Failing that, the
  first one before `## Contents`, else the first in the file. The PID filler
  uses the same table.
  - `Title` → `name`, `Type`, `SN`, `Version`/`Ver`, `Lang`/`Language` (default
    `en`), `PID` (read only when it holds a 64-hex txid).
- **Validation:** `Type`, `SN` and `Version` must agree with the file name. A
  change proposal (`FIMP (change proposal)`) is therefore skipped.
- **`desc`:** the Abstract section on one line. Code fences and sub-headings
  are dropped, `[text](link)` becomes `text`, and `**` and backticks are
  removed. It is clipped at a word, with "…", to fit the OP_RETURN.
- **Per type and sn,** only the highest version is used. Two different files
  with that same version are reported, and the first by path is used.

Change is decided by the DID alone. On 2026-10-08, 41 documents matched the
chain byte for byte. Of those, 32 descriptions equal this extraction; nine
FTSP descriptions were edited by hand at carve time. An update overwrites
such a hand edit.

## Matching

| | key | also |
|---|---|---|
| protocol | `type`+`sn` | the document's PID, when present, wins |
| code | `name` | |
| app | `stdName` | |

The result of matching is one of:
- **publish:** no record has the key.
- **update:** the record differs.
- **unchanged:** the record matches.
- **blocked:** the record is closed, or stopped. The parsers ignore an update
  to an inactive record, so it must be recovered first.
- **choose:** several records share the key. The user picks one in the review
  list.
- **invalid:** for example, a PID that the signer does not own.
- **pending:** carved by an earlier run, per the run log, and not on chain
  yet. The id is already known (the txid for a publish), so codes and apps
  can reference it. It is not offered for carving. After 2 hours it is
  marked "possibly dropped", with **Carve Again**, which forgets the logged
  carve. A pending publish stays pending even if the document changed
  since: a second publish would make a duplicate record, so the edit
  becomes an update once the publish lands. An update with a new DID on top
  of a pending update is offered, since a later update supersedes it.
- **orphan:** on chain but not in the repos. Orphans are listed and never
  stopped automatically.

## Code archive

`git archive` is not byte-stable. It writes the commit id into the archive
comment, and git 2.33 (installed here) has no `--mtime`, so archiving a tree
stamps the current time. Release Sync writes the zip itself
(`DeterministicZip`):

- entries come from `git ls-tree -r --full-tree <tag> -- <path>/`, read with
  `git cat-file --batch`, and are sorted by UTF-8 path;
- each entry is stored as `<name>/<path inside the module>`. Submodules are
  left out; a symlink is stored as a file holding its target;
- every entry is dated 1980-01-01 00:00. There are no extra fields, no
  comment and no directory entries. Unix mode is 0755 for git mode 100755,
  otherwise 0644;
- an entry is deflated (`COMPRESSION_ZLIB`, zlib level 5) when that is
  smaller, otherwise stored.

`testTheBytesArePinned` pins one archive's DID, so a macOS update that changed
the encoder would fail that test before it changed every code's DID.

## Works

A manifest's `works` (FVEP11 section 5) are scanned with the release tag:
an asset's DID comes from GitHub's digest, so a video is not downloaded unless
GitHub has no digest; a repo `path` is read
with `git cat-file blob <tag>:<path>` into the work folder.

- **Matching**: by the entry's `id`, else by kind + title among the signer's
  texts and media (fetched only when some manifest has works, deleted ones
  included). Two records with that title need a choice, as for duplicates.
- **Unchanged**: same DID, same manifest fields, same `https://` locations, and
  a DISK location present when `disk` is set.
- **Run**: after apps, images first. Every work's file is stored on DISK first;
  a `disk` work also has its `(sid)` put first in `locas`; the carve then goes through the session's
  usual text/media carve, so it also shows under My Texts / Images / Sounds /
  Videos. After a publish the new id is written into the entry as `"id"`,
  with any review edits; commit the manifest afterwards.
- **Cover**: an entry's `cover` names an image work of the manifest (by its
  `asset`/`path`) or an `imageId`. Images are carved first and their new id
  goes into the work's carve; a cover that now names another id, or was
  dropped from the manifest, makes the work an update.
- **Review**: `WorkReviewSheet` edits title, type, language, authors, format and
  summary; the file, DID and locations are locked.
- **Signer**: a manifest with `"owner"` is carved only by that FID; with any
  other, its entries show as invalid and the repo row says whom to switch to.

## Run log and resume

Each carve is appended to `<dataDirectory>/release-sync/<FID>.json` with its
key, id, txid and DID. If a later run plans the same carve for the same DID,
it is skipped and the logged id is used, so an interrupted run resumes
without carving anything twice. The same log marks entities as
**pending** until the chain shows the carve. Delete the file to forget the
log.

## Folders per FID

Each live FID has its own repo folders, kept in
`<dataDirectory>/release-sync/<FID>.repos.json` beside its run log, with its
own work folder `release-sync/work/<FID>/`. `dataDirectory` belongs to the
vault's main identity, so neither vaults nor the FIDs of one vault share a
list. Builds before 2026-11-01 kept one list in the app's preferences
(`releaseSync.repos`); a FID without its own list is offered those folders
once, or can start empty.

## Files

| Part | Path |
|---|---|
| Manifest | `FCDomain/ReleaseSync/ReleaseManifest.swift` |
| Protocol documents | `ProtocolDoc.swift` |
| Zip | `DeterministicZip.swift` |
| git / gh | `ReleaseTools.swift` |
| Scan | `ReleaseScanner.swift` |
| Chain | `ReleaseChainState.swift` |
| Plan | `ReleasePlan.swift` |
| Run | `ReleaseRunner.swift`, `SessionReleaseBackend.swift` |
| Works | `ReleaseWorks.swift` |
| UI | `Sources/FreerForMac/Views/Panes/ReleaseSyncToolView.swift` (`WalletPane.releaseSync`), `WorkReviewSheet.swift` |
| Tests | `FCDomainTests/ReleaseSync/ReleaseSyncTests.swift`, `ReleaseWorksTests.swift` |
| Live tests | `ReleaseSyncLiveTests.swift` (`RELEASE_SYNC_FAPI`, `RELEASE_SYNC_OWNER`, `RELEASE_SYNC_REPO(S)`) |
