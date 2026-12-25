# Loop Tokenlist

Shared asset metadata and logos for Loop Wallet and Loop Data.

## Submit an Asset

1. Fork the repo and create a branch.
2. Add `<network>/<asset-folder>/info.json` and a logo. Networks: `mainnet`, `devnet`, `testnet`.
3. Follow [the metadata schema](schema/asset.schema.json) and run:

   ```sh
   go test ./...
   go run ./cmd/validate-assets
   ```

4. Open a PR with public issuer documentation. Address CI failures and reviewer feedback before merge.

## Rules

- Submit public information only. No secrets, private endpoints, or authenticated URLs, and no personal data beyond the signer's name and title in a terms acceptance. Validation does not detect all sensitive data.
- Logos must be PNG, square, 128-1024 pixels per side, and no larger than 2 MB. Recommended: 256x256 or 512x512. Paths are relative to `info.json`.
- Asset keys are unique per network regardless of case, so `USDCx` and `usdcx` cannot both exist in one network. Keep a key's case as written; changing it counts as a rename. Preserve existing keys, on-chain identities, and decimals; disable assets instead of deleting them.
- Assets with the same network and admin party must share an issuer name and registry URL.
- In a PR from a fork, `wallet.visibleByDefault` and `data.listed` are `false` on a new entry, and nobody turns them on for an existing one. We do that after we've looked at the token.
- `description` is optional: one plain line of at most 140 characters that says what the token is. Leave it out of entries until Loop Wallet and Loop Data run validator v0.5.0. An older validator rejects it.
- Direct/reference pricing uses ordered sources with a positive decimal-string multiplier (default `"1"`). Fixed USD pricing and unavailable pricing are standalone choices, never fallbacks.
- Supported providers are `coinmarketcap`, `coingecko`, and `issuer`. Use a positive numeric CMC ID (no leading zeros, at most signed 64-bit) or a lowercase CoinGecko API ID, not a URL. CMC sources must come before CoinGecko when both are present; any provider can be used alone. Each provider can appear only once per source list.
- A source may set `kind`: `market` (the default), `nav`, or `issuer_reference`. Sources of different kinds never stand in for each other. A source may also set `maxAge`, the age in seconds after which a consumer asks the next source of the same kind; `0` accepts any age and the largest value is `604800` (7 days).
- Leave `kind` and `maxAge` out of entries until Loop Wallet and Loop Data run validator v0.2.0. An older validator rejects them.
- An `issuer` source carries prices the issuer signs. It goes in `direct` pricing without a `multiplier`, needs `kind` `nav` or `issuer_reference`, and its `providerAssetId` is the issuer's feed ID with the entry's network in front, such as `mainnet:usty-nav`. A feed ID can be on only one entry, regardless of case, and an entry with an `issuer` source must list `issuerKeys`.
- An `issuer` source of kind `nav` may set `maxMoveBps`, from `1` to `1000`. Loop Data holds a NAV for approval when it moves that many basis points or more from the feed's latest value, or from its value 24 hours earlier. With `maxMoveBps`, the source may also set `targetNav`, the NAV the fund keeps, as a positive decimal string such as `"1"`. A NAV that far or farther from `targetNav` is held too, the feed's first NAV included. On `mainnet`, the source must set `maxMoveBps`.
- `issuerKeys` lists one or two keys the issuer signs this entry's prices with, each with a `kid` and a `publicKey`: a secp256k1 public key in lowercase hex DER (uncompressed SPKI), the format the Canton Data Standard uses. Never submit a private key; if one reaches a PR, treat it as leaked and replace it. A key can't be on entries in two networks, or of two admin parties in one network. Within an admin party in a network, a key keeps the same `kid` on every entry, and a `kid` names one key regardless of case.
- A key may also set `codec`, the Canton Data Standard codec it signs under: `v2-datapoint-hash`, the default, or `v3-datapoint-hash`. A key keeps the same codec on every entry and never changes it, so moving to another codec takes a new key with a new `kid`. Loop Data only checks `v2-datapoint-hash` for now and treats a `v3-datapoint-hash` key as untrusted.
- Leave `issuer` sources and `issuerKeys` out of entries until Loop Wallet and Loop Data run validator v0.3.0. An older validator rejects them.
- Leave `maxMoveBps`, `targetNav`, and `codec` out of entries until Loop Wallet and Loop Data run validator v0.4.0. An older validator rejects them.
- Asset keys are at most 64 characters, start with a letter or digit, and use ASCII letters, digits, spaces, `.`, `_`, or `-`. Key IDs follow the same rules without spaces and are unique on an entry regardless of case. Names, issuer names, instrument IDs, and provider IDs are at most 128 characters; symbols are at most 64. Text fields cannot contain control characters. URLs are limited to 2048 characters, admin parties to 255, and logo paths to 256.
- Market keys and aliases used by Loop Data (such as `btc`, `eth`, and `cbtc`) are reserved regardless of case. Existing entries are allowed only for the identities recorded in `validator/reserved-assets.json`; new issuers must choose a different key. Display symbols do not need to match asset keys.

CI checks metadata, logos, consistency, and changes to existing identities. Reviewers verify issuer and pricing information. Merging does not guarantee immediate availability in every app.

## Issuer File

An issuer can serve `/.well-known/loop-issuer.json` on the host of its entries' `website`, whatever the website's path. Loop Data reads it over HTTPS from that exact host and port. It follows at most three redirects on the same host and none to another host, `www.` included. The file is one JSON object of at most 64 KiB:

```json
{
  "parties": [
    { "network": "mainnet", "adminParty": "usty-issuer::1220...", "instruments": ["USTY"] }
  ],
  "keys": [
    { "network": "mainnet", "kid": "usty-1", "publicKey": "3056301006072a8648ce3d020106052b8104000a034200...", "validFrom": "2026-12-01T00:00:00Z" }
  ]
}
```

- `parties` is required, and an empty list lists no one. `instruments` limits a party to those instrument IDs. Without it the party covers all its instruments, and an empty list covers none.
- `keys` lists the keys the issuer signs prices with, with the same `kid`, `publicKey`, and `codec` as the entry's `issuerKeys`. `codec` is optional in both, and leaving it out means `v2-datapoint-hash`. `validFrom` and `validUntil` are optional UTC times ending in `Z`. A key Loop Data can't read is skipped.
- Values compare exactly. Unknown fields are ignored.
- Loop Data trusts a key for an entry's prices only while both the entry's `issuerKeys` and the file list it, and the file lists the entry's admin party and instrument for its network. It reads the file every hour. Taking a key out of the file, or answering 404 or 410, drops it at the next read. Any other answer it can't use, like a timeout, a 5xx or a page that isn't the file, keeps the last answer for 24 hours. An entry with `"listed": false` gets no trusted keys.

## Issuer Kit

`cmd/issuer-kit` is for issuers whose entry has an `issuer` source of kind `nav`. It makes the key, signs a NAV and posts it to Loop Data. Run it from a checkout of this repo:

1. Make a key. This writes the private key to a new file only you can read and prints the `publicKey`. Keep the file out of the repo:

   ```sh
   go run ./cmd/issuer-kit key -out ~/usty-1.pem
   ```

2. List the `publicKey` with a `kid` of your choice, such as `usty-1`, in the entry's `issuerKeys`, as the Rules above allow, and in the issuer file's `keys`. The kit signs only under `v2-datapoint-hash`, so leave `codec` out of both.

3. Sign a NAV, and post it within 15 minutes. Each network has its own intake, and we give you its address:

   ```sh
   go run ./cmd/issuer-kit sign -key ~/usty-1.pem -card mainnet/usty/info.json -nav 1.0250 -currency USD \
     -as-of 2026-12-16T16:00:00Z -expires-at 2026-12-17T18:00:00Z > ~/nav.json
   go run ./cmd/issuer-kit post -url https://<intake>/v1/prices -body ~/nav.json
   ```

`-as-of` is the time the NAV is for. `-expires-at` is when Loop Data shows it as stale at the latest, so set it a little after the next NAV is due. Write `-currency` the same way each time: `usd` isn't `USD`.

The answer has a `status`. `accepted` means the NAV is the entry's latest, `pending` that Loop Data holds it for approval, `outdated` that a newer one is already in, and `duplicate` that this one is. `rejected` stores nothing and gives a `reason`, and after `unavailable` or `error` you can post the same file again. `post` exits with 1 on those three. When `rejected` has the `reason` `rate_limited`, too many requests came in at once, so post the same file again after a few seconds. When `unavailable` has the `reason` `paused`, Loop Data isn't taking NAVs from any issuer for now, so post the file again later, or sign the NAV again if the file is over 15 minutes old by then. To correct a NAV, sign it again with the same `-as-of`.

## Issuer Terms

A PR that puts an issuer key on an entry, as a new key or a replacement, needs the issuer's acceptance of the Loop Issuer Terms, signed with that key. Each version of the terms is its own file in `terms/` and never changes. Once the entry lists the key, sign the acceptance of the version you accept with the kit:

```sh
go run ./cmd/issuer-kit accept -key ~/usty-1.pem -card mainnet/usty/info.json -terms terms/<version file> \
  -legal-name "USTY Issuer Ltd" -signer "Jane Doe" -title "Chief Executive Officer" -email nav@usty.example
```

It writes `terms-<version>-<kid>.json` next to the entry. Add it to the PR and keep it in the repo after the merge. The statement names the network, the admin party, the key, and every asset of the admin party that lists the key. `-signer` is the person authorized to accept for the issuer, and `-email` gets Loop's notices, so use a role address on the domain of the entry's `website`. The statement is public, with the signer's name and title. Its signature is a low-S DER signature in lowercase hex over SHA-256 of `loop-issuer-terms-acceptance-1`, a newline, and the statement's lines joined by newlines.

## Badges

Loop Data shows two badges on an asset, each for 24 hours after its last yes:

- **Registry listed**: `GET {registryUrl}/metadata/v1/info` answers the entry's admin party as `adminId`, and `GET {registryUrl}/metadata/v1/instruments/{instrumentId}` answers the entry's instrument as `id`. A 404 for the instrument or a different `adminId` or `id` removes the badge at once.
- **Issuer listed**: the issuer file lists the entry's admin party and instrument for its network. A file that doesn't list them removes the badge at once.

A registry or issuer file that can't be fetched or read leaves its badge as it is. For the issuer file that includes a 404 or 410.
