# Games — cross-client spec

Small turn-based games played live in a Square or a Room. The first is **Gomoku**. Two
members play; every other member can watch, chat and show support for a side.

Status: **built on all three platforms, for Squares and Rooms. Squares are tested;
a Room game across the three platforms is still to be tried.** Nothing is
released, so the format may still change. "The chat" below means the Square or
Room a game is played in. The same file is kept in both repositories —
`FreerForMac/GAME_SPEC.md` and `Freer/docs/GAME_SPEC.md` — so change both
together.

## 1. Decisions

1. **Squares and Rooms.** A Square's games are public; a Room's are for its members only. Not in Teams. P2P may come later, and needs another answer for the clock, since its two players share no DOCK.
2. **No betting, points, prizes, tips or rankings.** Support is only a visible sign of who you are cheering for.
3. **No undo.**
4. **Android, Mac and iOS ship together.**
5. **No game server and no transaction.** A game is a series of signed IM messages on the chat's DOCK. Each app works out the state from them.
6. **The chat's DOCK sets the order and the time**, not the sender's timestamp (§4).

## 2. What the user sees

- **Games page:** *Games* in the chat's attachment menu (a button beside the message box on the Mac). It lists the games this app can start, each with its clocks: one tap posts the challenge. Below are the games being played in this chat, then the challenges still open, the latest active first; a tap opens one. A new game gets an entry here, not one of its own in the menu.
- **Card:** one card per game, updated in place. It shows the board, both avatars and CIDs, whose move it is, the time left and the supporters of each side. Moves and support are never chat rows.
- **Board screen:** tap the card for the full board with the chat below it. Spectators can tap a side to support it.
- **Placing a stone:** tap to preview, then confirm, since there is no undo. The stone looks "sending" until the DOCK has returned it (§4).
- **End:** the card shows the winner and how the game ended, with **Replay** and **Rematch**.
- **Unread and notifications:** members are notified only of a new challenge, not of results. The two players are also told when it becomes their turn. Nothing else.
- **Nobody FIDs:** the app offers them no play or support button, since anyone can sign as them.

## 3. Messages

A new `ContentType`, **`GAME`, ordinal 22**, appended after `CALL` on every platform. `type` is `SQUARE` or `ROOM` and `targetId` is the chat's id. In a Square the body is unsealed, as FIMP3 requires. In a Room it is sealed with the symkey, as FIMP2 requires, and an unsealed one is ignored. Either way the envelope is signed by its author, after sealing: the symkey alone proves nothing, since every member holds it. `content` is JSON:

| Field | In | Meaning |
|---|---|---|
| `game` | all | `"gomoku"` |
| `v` | all | Rules version, `1` |
| `op` | all | See below |
| `gameId` | all | `<challenger FID>.<16 random hex>` |

| `op` | Sent by | Extra fields | Meaning |
|---|---|---|---|
| `CHALLENGE` | any member | `clock`: `LIVE` or `SLOW`; `to` (optional FID); `black` (optional): `ACCEPTER` (default) or `CHALLENGER` | Opens a game. With `to`, only that FID can accept. |
| `CANCEL` | challenger | — | Withdraws a challenge nobody has accepted. |
| `ACCEPT` | another member | — | Starts the game. |
| `MOVE` | player to move | `moves` | The **whole** move list, ending with the new move. |
| `RESIGN` | either player | — | The other player wins. |
| `CLAIM` | player waiting | `n`: moves played so far | Wins because the other player ran out of time. |
| `SUPPORT` | non-player | `side`: `BLACK` or `WHITE` | Shows support. |

`moves` has two letters per move, column then row, each `a` to `o`: `"hhihhi"` is three moves. The longest possible list is 450 bytes.

- A `CHALLENGE` whose `gameId` does not begin with its verified sender's FID is ignored, so nobody can take over another player's game.
- `EDIT` and `DELETE` never apply to a `GAME` message.
- A message is ignored if its content is over 2048 bytes of UTF-8 or not valid JSON, or if a field listed here has the wrong type or an unknown value. An empty `to` counts as absent; a `to` naming the challenger is invalid.
- Content is also refused if it has a control character, a backslash, a trailing comma, the same field name twice (at any level), more than 8 levels of nesting, a number that is not a whole number from 0 of up to 15 digits, or anything before `{` or after `}`. JSON libraries disagree about these, and a hostile member could otherwise show different games to different apps.
- An unknown `op` is ignored. For an unknown `game` or `v`, a `CHALLENGE` shows a card saying "Update Freer to see this game", without naming a game. A new game must therefore keep the content rules above and the fields `game`, `v`, `op` and `gameId`.

**Older apps** silently drop unknown content types. With each `CHALLENGE` the app therefore also posts a `TEXT` whose `threadId` is the `gameId`: "I opened a Gomoku game. Update Freer to play or watch." Apps that know `GAME` hide that text. Remove this once most users have updated.

## 4. Order and time

Every rule below that says "first", "before" or "after" uses the DOCK item's **`(createTime, id)`**, ascending. The chat's DOCK stamps `createTime` on storing an item, including one forwarded from a member's own DOCK. If a signed message is stored more than once, its earliest item counts.

Consequences for the apps:

- `createTime` must be kept with the message as a local field, not on the wire.
- **A `GAME` message counts only when fetched from the chat's own DOCK.** A copy from another DOCK, or sent directly, is dropped, and dropped before the replay check remembers it, so the real one is still taken in.
- **Not known is not "another DOCK".** Right after a login an app may fetch before it knows which DOCK serves which chat. A `GAME` item that arrives then is kept, and judged once the chat's DOCK is known. The DOCK will not hand it over again.
- The `dock.put` reply has no `createTime`, so a player learns the time of their own move by fetching it back. `GAME` must be handled before the check that skips one's own messages.
- **A Room needs a DOCK.** Creating a Room requires one. A Room that has none shows no *Games*. When a Room's DOCK cannot be found just now, a game message waits; it never goes to the sender's own DOCK instead.

**Held messages (Rooms).** The key or the member list can arrive after the messages that need it. Such a message is kept as it came, sealed, with its DOCK id and time, and taken in when:

- the key that opens it arrives; or
- the owner's `ROOM_INFO` names its sender as a member.

It then counts at its DOCK time, as if it had never waited. An app holds up to 128 messages of one sender and 512 of one Room, for 30 days. The versions they need are asked for with the chat's other missing keys.

The DOCK operator could reorder messages or lie about the time. With nothing at stake, that is accepted. The operator cannot forge a move.

## 5. Rules

All apps must reach the same state from the same items. A message that breaks a rule is ignored.

**Starting**
1. Only messages from the chat's members count: for a Square, FIMP3 §8.2; for a Room, the member list this device holds when it takes the message in. Two devices may hold different lists for a moment, so a message sent just as its author is removed may count on one and not the other. Someone removed from a Room can no longer move, and loses on time.
2. A challenge lapses if not accepted within 10 minutes (`LIVE`) or 24 hours (`SLOW`).
3. A FID has one open challenge per chat. A newer one replaces it; games already started are unaffected. A second `CHALLENGE` with a `gameId` already used is ignored.
4. The first valid `ACCEPT` or `CANCEL` decides. The challenger cannot accept.

**Playing**
1. The board is 15×15. Black moves first. Five **or more** in a row, in any direction, wins. No forbidden moves. A full board is a draw.
2. A `MOVE` must come from the player whose turn its last move is, and that move must be on an empty point.
3. Its list must begin with every move already accepted. The first valid message for a move number stands.
4. **A move counts only once its own player has signed it.** A list that is ahead by more than one move is held, not shown. It is accepted when the other player has signed the same list up to the move before, whichever of the two arrives first. Otherwise a player could sign a list with invented moves for the opponent. While a list is held the card says it is catching up. An app keeps the 8 newest held lists of each player.
5. The app works out a win or draw from the board. There is no "I won" message.

The last move message of each player together prove all the moves, even after older ones have expired. The `CHALLENGE` and `ACCEPT` are still needed to know who plays which colour, so in a `SLOW` game the app SHOULD store those two for 30 days if the DOCK allows it. Without them the game is not shown.

**Clock**
1. `LIVE` allows 2 minutes a move, `SLOW` 24 hours. It counts from the item before: the item that completed the previous move, or the `ACCEPT`.
2. A late move still counts if it is stored before a valid `CLAIM`.
3. A `CLAIM` is valid if its `n` matches the position and it is stored after the time ran out. Any other claim is ignored.
4. The app estimates the DOCK's clock from the items it fetches: an item is stored before it arrives, and its own are stored after it sent them. It believes the phone's clock until these prove it wrong. It offers *Claim win* 10 seconds after the deadline by that estimate.
5. A game with no move, resignation or claim for 7 days is abandoned, with no winner. Later messages for it are ignored.

**Support**
1. Anyone but the two players may support, from the `ACCEPT` until the end.
2. A supporter's latest choice counts, and one FID counts once. CD, weight and reputation make no difference.
3. The card shows the supporters' avatars and a count for each side. When the game ends the count freezes. Nothing is recorded about who "guessed right".

**Rematch** posts a new `CHALLENGE` with `to` set to the opponent and `black` set so that the loser plays black. After a draw, the colours swap.

## 6. Cost and speed

- Each op is one paid `dock.put` of under 1 KB, paid by its sender; a typical game is a few dozen. Readers pay the DOCK's normal fetch fee.
- `GAME` messages get no delivery or read receipts.
- An open chat is checked every 3 seconds (10 on Battery saver), so a move normally appears within a few seconds.
- DOCK items last 7 days by default. A finished game stays in the apps that saw it.

## 7. Code

- **Rules engine:** a pure function from one chat's items to its games, with no UI, network or clock. Java: `FC-AJDK/.../game/` (`Gomoku`, `GameContent`, `SquareGames`). Swift: `Packages/FCDomain/.../Game/`, the same three. The caller drops non-members' messages first.
- **Shared test vectors** (`gameVectors.json`, the same file in both repositories) are the main safeguard. They cover wins in every direction, six in a row, a full board, two accepts, conflicting moves, gaps, replays, late moves, early claims, changed support and a forged `gameId`.
- **Avatars** are the existing FID avatars, unchanged. Black and white stones stay plain, because an avatar is unreadable at that size.
- **Chat key:** apps file games by type and id together. A Room's id is chosen by its creator, so it must never be taken for a Square's.
- Apps: Android `app/…/freer/game/` (`HeldGames` keeps what a Room's key or list is missing for); Mac and iOS share `FCDomain/Game/` (`GameBoard`, `HeldGames`, `ActiveSession+Games`) and hold the same `GameViews.swift`.
- When the app gives up sending an act, the game's screen says so until the player acts again.

## 8. Steps

1. Rules engine and vectors, Java and Swift.
2. Android: `GAME` type, storing `createTime`, card and board screen.
3. Mac and iOS: the same.
4. Test one game across all three platforms, with a spectator on each and one on an older version.
5. Protocol documents: `GAME` in FIMP0, the allowed list in FIMP3 §4.2, and a new FIMP document for games.
6. Rooms on Android. Done 2026-12-26, tried by one person with two FIDs.
7. Rooms on Mac and iOS. Done 2026-12-26, to be tried.
8. Test a Room game across all three, with a member who gets the key late.
9. Chess and Xiangqi: draw offers, longer moves, a Red side.
10. Release all three together.

**Later:** avatar effects (glow for CD, age ring for birth height, win and loss animations) and games in P2P.
