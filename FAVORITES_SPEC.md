# Favorites (收藏) — shared spec

Freer Android, Freer Mac and Freer iOS keep the same Favorites list on each
device, with the same rules, so a user moving between them finds the same
behaviour. Version 1 is **local only**: nothing is carved, uploaded or sent.

## What can be a favorite

One list per kind. The kind names are the wire names, lower case:

| kind       | pane                 | chain index | Android | Mac/iOS |
|------------|----------------------|-------------|---------|---------|
| `text`     | Text                 | `text`      | yes     | yes     |
| `image`    | Image                | `image`     | yes     | yes     |
| `sound`    | Sound                | `sound`     | —       | yes     |
| `video`    | Video                | `video`     | yes     | yes     |
| `app`      | App                  | `app`       | yes     | yes     |
| `service`  | Service              | `service`   | yes     | yes     |
| `protocol` | Protocol             | `protocol`  | yes     | yes     |
| `code`     | Code                 | `code`      | yes     | yes     |

A favorite names a **published record by its chain id** (the work id, the
app/service/protocol/code id). Drafts cannot be favorites: they have no
chain id yet.

## The record

```json
{
  "kind": "app",
  "id": "<record id>",
  "addedAt": 1764729600000,
  "snapshot": { ...the record as last read from the chain... }
}
```

- `addedAt` is milliseconds since the epoch.
- `snapshot` is the record as last read, JSON-encoded by the app's own record
  type (Android: the FcEntity's JSON; Mac/iOS: the Codable record). It is
  per-device and never synced. It is what the tab shows while offline and
  before the refresh answers. Rows are
  drawn from the snapshot by the same row code the pane already uses for
  that kind, so a favorite looks like the same record under Registry,
  Discover or Mine.
- The list's **order is the user's order**: an array position, not a sort.

## Storage

Per identity (FID), in that identity's encrypted local store, never shared
between identities.

- **Android:** `LocalDB<FavoriteItem>` from `DatabaseManager.getEntityDatabase(fid, …)`,
  key `"<kind>:<id>"`, order in a `position` field (smaller first).
- **Mac/iOS:** `TypedStore<[Favorite]>` in namespace `favorites.v1`, key =
  kind, value = the ordered array.

At most **200** favorites per kind. Adding the 201st is refused with a
message; nothing is evicted silently.

## Behaviour

1. **Add.** Android: the bookmark on each list row or card (outline = not a
   favorite, filled = favorite; a tap toggles), the bookmark on a work's
   detail screen, and on the App / Service / Protocol / Code lists, tick
   cards then More → Add to Favorites for many at once.
   Mac/iOS: the Favorite (bookmark) button in a row's action strip, or the
   row's context menu. Only published records (not drafts). A new
   favorite goes to the **top** of its list. Adding one already there does
   nothing (it does not move).
2. **Remove.** The same toggle, or on the Favorites tab: Android long-press
   → Remove from Favorites; Mac/iOS context menu → Remove from Favorites.
   Removing costs nothing and is undone by adding again.
3. **Reorder.** On the Favorites tab: Android drags a row by its ≡ handle;
   Mac/iOS drag a row onto another (it lands before that row), or use the
   context menu's Move to Top / Move Up / Move Down. The new order is saved
   at once.
4. **Search box.** On the Favorites tab the search box filters the rows on
   screen only. It never queries the chain, and reordering is not offered
   while a filter hides rows (the result would be ambiguous).
5. **Refresh.** When the tab opens, and on pull-to-refresh / Refresh, the
   app reads all of the kind's favorite ids in one `base.getByIds` on the
   kind's index and replaces each snapshot with what came back. An id the
   server does not return **keeps** its snapshot and is shown with a
   “Not found” chip — it may be an indexer gap, and the user's choice is
   not dropped. A failed request changes nothing and says so once.
6. **State chips** come from the snapshot itself: `deleted` for works,
   `active == false` (Stopped) and `closed` for the Construct kinds — the
   same chips the pane shows elsewhere.
7. **Open.** Tapping a favorite opens the same detail the pane opens for
   that record.

## Tab placement

- Text / Image / Sound / Video: **Following, Favorites, Mine, Discover,
  Deleted, Drafts.** Other tabs mark a favorited row with a “Favorite” chip
  (Mac/iOS).
- Mac/iOS App / Service / Protocol / Code: **Registry, Favorites, Mine,
  Drafts, Hidden.**
- Android App / Service / Protocol / Code have no tab bar: a bookmark button
  in the bottom bar opens their Favorites screen, and the More menu has
  “Add to Favorites” for the selected cards.

## Not in v1

- Sync between devices. When it comes it will be the per-kind arrays above,
  as one JSON document `{"ver":1,"favorites":{"<kind>":[{"id","addedAt"}]}}`
  encrypted to the user's own key on their DOCK. Snapshots are not synced;
  each device refreshes its own.
- Statements, Proofs, Tokens, Contacts.
