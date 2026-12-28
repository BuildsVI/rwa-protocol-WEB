# RWA Protocol — Web

Public site for RWA Protocol on Robinhood Chain (chain id 4663).

Static page. No build step, no dependencies. Deployed on Vercel from the repo root.

| File | What it is |
|---|---|
| `index.html` | the whole site — markup, styles and the component logic |
| `support.js` | rendering runtime (generated; do not edit) |
| `protocol.js` | the on-chain layer: ABI codec, reads, transactions |
| `deployments.js` | the address book (**generated** — see below) |

## How it talks to the chain

`protocol.js` has no dependencies, because this repo has none. It hand-rolls
Keccak-256 for function selectors and ABI encode/decode for the small, fixed
set of calls the site makes. Reads are batched through Multicall3 against the
public RPC, so a visitor sees live figures without connecting a wallet; writes
go through the connected EIP-1193 provider.

Everything is denominated in **native ETH** — buy, sell, deposit, redeem and
stake. USDG is the protocol's internal accounting unit and a supported input,
but a user never has to acquire it. The protocol converts through the deep
WETH/USDG pool, which costs about a basis point.

## Updating the addresses

`deployments.js` is generated. Do not hand-edit it: a wrong address here sends
user funds to the wrong contract and nothing downstream would catch it.

From the contracts repo, after a deploy:

```sh
node script/sync-web.js 4663 --out ../rwa-protocol-WEB/deployments.js
```

Commit the result; Vercel redeploys on push. Until the addresses are real the
site renders its pre-launch state — figures show as unavailable rather than as
estimates, and the action buttons stay disabled.

## Keeping it honest

The site encodes calls from hand-written signature strings, so a wrong
signature is a silent revert at click time rather than a compile error. The
contracts repo guards against that:

```sh
node script/check-web-abi.js --web ../rwa-protocol-WEB
```

It extracts every signature this site uses and fails if any of them does not
exist on a compiled contract. It runs in that repo's CI.
