// protocol.js — the site's on-chain layer.
//
// Everything the UI needs to read protocol state and send transactions, with
// no build step and no dependencies, because that is the constraint this repo
// is built on. That means a hand-rolled ABI codec rather than ethers/viem;
// the surface is small and fixed, so this is a few hundred lines rather than
// a megabyte of bundle.
//
// Reads go to the public RPC over plain fetch, batched through Multicall3, so
// the page shows live figures to a visitor who has never connected a wallet.
// Writes go through the connected EIP-1193 provider.
//
// Exposes `window.RWA`.
(function () {
  "use strict";

  var D = window.RWA_DEPLOYMENTS;
  var ZERO = "0x0000000000000000000000000000000000000000";

  // =========================================================================
  //  keccak256 — needed for function selectors, and nothing else.
  // =========================================================================
  // Keccak-256 over 64-bit BigInt lanes. Selectors could have been hardcoded,
  // but then adding a call means hand-computing a hash, and a wrong selector
  // fails as an unexplained revert at click time. Lanes are BigInt rather than
  // hi/lo Int32 pairs: slower, but this only ever hashes short signatures
  // (cached below), and the 32-bit version is far easier to get subtly wrong.
  var MASK64 = (1n << 64n) - 1n;

  var KECCAK_RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
  ];
  // Rho rotation offsets, indexed by lane = x + 5y.
  var KECCAK_ROT = [
    0n, 1n, 62n, 28n, 27n,
    36n, 44n, 6n, 55n, 20n,
    3n, 10n, 43n, 25n, 39n,
    41n, 45n, 15n, 21n, 8n,
    18n, 2n, 61n, 56n, 14n
  ];

  function rotl64(v, n) {
    if (n === 0n) return v;
    return ((v << n) | (v >> (64n - n))) & MASK64;
  }

  function keccakF(A) {
    var C = new Array(5), Dv = new Array(5), B = new Array(25);
    for (var r = 0; r < 24; r++) {
      var x, y;
      // theta
      for (x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
      for (x = 0; x < 5; x++) Dv[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1n);
      for (x = 0; x < 5; x++) for (y = 0; y < 25; y += 5) A[x + y] ^= Dv[x];
      // rho + pi:  B[y, 2x+3y] = rot(A[x, y], r[x, y])
      for (x = 0; x < 5; x++) {
        for (y = 0; y < 5; y++) {
          B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(A[x + 5 * y], KECCAK_ROT[x + 5 * y]);
        }
      }
      // chi
      for (y = 0; y < 25; y += 5) {
        for (x = 0; x < 5; x++) {
          A[x + y] = B[x + y] ^ ((~B[((x + 1) % 5) + y] & MASK64) & B[((x + 2) % 5) + y]);
        }
      }
      // iota
      A[0] ^= KECCAK_RC[r];
    }
  }

  function keccak256(bytes) {
    var RATE = 136; // 1088 bits, the Keccak-256 rate
    var A = new Array(25).fill(0n);
    var padded = Array.prototype.slice.call(bytes);
    padded.push(0x01);                                  // Keccak (not SHA-3) domain byte
    while (padded.length % RATE !== 0) padded.push(0x00);
    padded[padded.length - 1] |= 0x80;

    for (var off = 0; off < padded.length; off += RATE) {
      for (var i = 0; i < RATE / 8; i++) {
        var lane = 0n;
        for (var b = 7; b >= 0; b--) lane = (lane << 8n) | BigInt(padded[off + i * 8 + b]); // little-endian
        A[i] ^= lane;
      }
      keccakF(A);
    }

    var out = [];
    for (var j = 0; j < 4; j++) {          // 4 lanes = 32 bytes
      var v = A[j];
      for (var k = 0; k < 8; k++) { out.push(Number(v & 0xffn)); v >>= 8n; }
    }
    return out;
  }

  var _selCache = Object.create(null);
  function selector(sig) {
    var hit = _selCache[sig];
    if (hit) return hit;
    var bytes = [];
    for (var i = 0; i < sig.length; i++) bytes.push(sig.charCodeAt(i) & 0xff);
    var h = keccak256(bytes);
    var out = "0x" + h.slice(0, 4).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
    _selCache[sig] = out;
    return out;
  }

  // =========================================================================
  //  ABI encode / decode
  // =========================================================================
  function padHex(h) { return h.replace(/^0x/, "").padStart(64, "0"); }
  function encAddr(a) { return padHex((a || ZERO).toLowerCase()); }
  function encUint(v) { return padHex(BigInt(v).toString(16)); }
  function encBool(b) { return padHex(b ? "1" : "0"); }
  function encBytes(hex) {
    var body = hex.replace(/^0x/, "");
    var len = body.length / 2;
    var padTo = Math.ceil(len / 32) * 64;
    return encUint(len) + body.padEnd(padTo, "0");
  }

  // Encodes a call. `types` mirrors `args` positionally. Dynamic `bytes` is the
  // only variable-length type used, and always last, which keeps the head/tail
  // layout trivial.
  function encodeCall(sig, types, args) {
    var head = "", tail = "", dynamicAt = -1, i;
    for (i = 0; i < types.length; i++) if (types[i] === "bytes") dynamicAt = i;
    for (i = 0; i < types.length; i++) {
      var t = types[i], v = args[i];
      if (t === "address") head += encAddr(v);
      else if (t === "bool") head += encBool(v);
      else if (t === "bytes") { head += encUint(types.length * 32); tail += encBytes(v); }
      else head += encUint(v); // every uintN
    }
    return selector(sig) + head + tail;
  }

  function sliceWord(data, i) { return data.slice(2 + i * 64, 2 + (i + 1) * 64); }
  function decUint(data, i) { var w = sliceWord(data, i); return w ? BigInt("0x" + w) : 0n; }
  function decInt(data, i) {
    var v = decUint(data, i);
    var lim = 1n << 255n;
    return v >= lim ? v - (1n << 256n) : v;
  }
  function decAddr(data, i) { return "0x" + sliceWord(data, i).slice(24); }
  function decBool(data, i) { return decUint(data, i) !== 0n; }

  // =========================================================================
  //  RPC
  // =========================================================================
  var rpcId = 0;
  function rpc(method, params) {
    return fetch(D.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: method, params: params })
    }).then(function (r) { return r.json(); }).then(function (j) {
      if (j.error) throw new Error(j.error.message || "rpc error");
      return j.result;
    });
  }
  function ethCall(to, data) { return rpc("eth_call", [{ to: to, data: data }, "latest"]); }

  // One eth_call for the whole dashboard. Individually these are ~25 round
  // trips, which on a public RPC is both slow and rate-limit bait.
  var MC_AGGREGATE3 = selector("aggregate3((address,bool,bytes)[])");
  function multicall(calls) {
    if (!calls.length) return Promise.resolve([]);
    var n = calls.length;
    var head = encUint(32) + encUint(n);
    var offsets = "", bodies = "", cursor = n * 32;
    calls.forEach(function (c) {
      var inner = encAddr(c.to) + encBool(true) + encUint(96) + encBytes(c.data);
      offsets += encUint(cursor);
      cursor += inner.length / 2;
      bodies += inner;
    });
    return ethCall(D.external.multicall3, MC_AGGREGATE3 + head + offsets + bodies)
      .then(function (res) {
        // Return layout for `Result[]` where Result = (bool success, bytes data):
        //   word 0        offset to the array (0x20)
        //   word 1        array length N
        //   word 2+i      offset of element i, RELATIVE TO word 2
        //   <element>     word 0: success
        //                 word 1: offset to `data`, RELATIVE TO the element start
        //                 ...    length word, then the payload
        // Both offsets are relative to different bases; conflating them reads
        // the payload as a length and silently yields empty results.
        var count = Number(decUint(res, 1));
        var out = [];
        for (var i = 0; i < count; i++) {
          var elem = 2 + Number(decUint(res, 2 + i)) / 32;
          var ok = decUint(res, elem) !== 0n;
          var lenWord = elem + Number(decUint(res, elem + 1)) / 32;
          var dLen = Number(decUint(res, lenWord));
          var start = 2 + (lenWord + 1) * 64;
          out.push(ok ? "0x" + res.slice(start, start + dLen * 2) : null);
        }
        return out;
      })
      .catch(function () { return calls.map(function () { return null; }); });
  }

  // =========================================================================
  //  Formatting
  // =========================================================================
  function fromUnits(v, dec) {
    if (v === null || v === undefined) return null;
    var s = BigInt(v).toString().padStart(dec + 1, "0");
    var whole = s.slice(0, s.length - dec), frac = s.slice(s.length - dec);
    return parseFloat(whole + "." + (frac || "0"));
  }
  function toUnits(str, dec) {
    var s = String(str == null ? "" : str).trim();
    if (!s || isNaN(Number(s))) return 0n;
    var neg = s[0] === "-"; if (neg) s = s.slice(1);
    var parts = s.split(".");
    var whole = parts[0] || "0";
    var frac = (parts[1] || "").slice(0, dec).padEnd(dec, "0");
    return BigInt(whole + frac) * (neg ? -1n : 1n);
  }
  function fmt(n, dec) {
    if (n === null || n === undefined || isNaN(n)) return "—";
    return n.toLocaleString("en-US", { minimumFractionDigits: dec, maximumFractionDigits: dec });
  }
  function fmtCompact(n) {
    if (n === null || n === undefined || isNaN(n)) return "—";
    if (n >= 1e9) return (n / 1e9).toFixed(2) + "B";
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
    return n.toFixed(2);
  }
  function shortAddr(a) {
    if (!a || a === ZERO) return "not deployed";
    return a.slice(0, 6) + "…" + a.slice(-4);
  }

  // =========================================================================
  //  Reads
  // =========================================================================
  var SEL = {
    balanceOf: "balanceOf(address)",
    allowance: "allowance(address,address)",
    totalSupply: "totalSupply()",
    decimals: "decimals()",
    // sUSDR / ERC-4626
    totalAssets: "totalAssets()",
    convertToAssets: "convertToAssets(uint256)",
    convertToShares: "convertToShares(uint256)",
    strictMode: "strictMode()",
    cooldownPeriod: "cooldownPeriod()",
    vestingPeriod: "vestingPeriod()",
    // USDR
    mintFeeBps: "mintFeeBps()",
    redeemFeeBps: "redeemFeeBps()",
    // Oracle
    rwaxNAV: "rwaxNAV()",
    rwaxPremiumBps: "rwaxPremiumBps()",
    equityMarketOpen: "equityMarketOpen()",
    // ATM
    premiumThresholdBps: "premiumThresholdBps()",
    epochIssueCap: "epochIssueCap()",
    subsidyShareBps: "subsidyShareBps()",
    // Staking
    earned: "earned(address)",
    rewardRate: "rewardRate()",
    rewardsDuration: "rewardsDuration()",
    // Treasury
    redemptionValue: "redemptionValue()",
    totalCollateralValue: "totalCollateralValue()",
    // PegController — the senior dividend rate the protocol is currently
    // targeting. This is the honest source for "sUSDR APR": a realised APR
    // cannot be derived from a single snapshot of a vesting stream.
    targetDividendBps: "targetDividendBps()"
  };

  function call(sig, types, args) {
    return encodeCall(sig, types || [], args || []);
  }

  /**
   * One round trip for the whole page. Returns plain numbers, and `null` for
   * anything that could not be read — the UI distinguishes "not loaded" from
   * "loaded and zero", so it never renders a confident $0.00 against a
   * contract that does not exist.
   */
  function loadState(account) {
    var c = D.contracts, x = D.external;
    if (!D.isLive) return Promise.resolve({ live: false });

    var q = [
      { to: c.navOracle, data: call(SEL.rwaxNAV) },
      { to: c.navOracle, data: call(SEL.rwaxPremiumBps) },
      { to: c.navOracle, data: call(SEL.equityMarketOpen) },
      { to: c.sUSDR, data: call(SEL.convertToAssets, ["uint256"], [10n ** 18n]) },
      { to: c.sUSDR, data: call(SEL.totalAssets) },
      { to: c.sUSDR, data: call(SEL.totalSupply) },
      { to: c.sUSDR, data: call(SEL.strictMode) },
      { to: c.sUSDR, data: call(SEL.cooldownPeriod) },
      { to: c.sUSDR, data: call(SEL.vestingPeriod) },
      { to: c.usdr, data: call(SEL.mintFeeBps) },
      { to: c.usdr, data: call(SEL.redeemFeeBps) },
      { to: c.usdr, data: call(SEL.totalSupply) },
      { to: c.juniorATM, data: call(SEL.premiumThresholdBps) },
      { to: c.juniorATM, data: call(SEL.epochIssueCap) },
      { to: c.juniorATM, data: call(SEL.subsidyShareBps) },
      { to: c.staking, data: call(SEL.totalSupply) },
      { to: c.staking, data: call(SEL.rewardRate) },
      { to: c.staking, data: call(SEL.rewardsDuration) },
      { to: c.treasury, data: call(SEL.redemptionValue) },
      { to: c.treasury, data: call(SEL.totalCollateralValue) },
      { to: c.rwax, data: call(SEL.totalSupply) },
      { to: x.WETH, data: call(SEL.balanceOf, ["address"], [c.poolRwaxQuote]) },
      { to: c.pegController, data: call(SEL.targetDividendBps) },
      // TVL del vault donde se coloca el colateral senior. Es de Spark, no
      // nuestro, y la UI lo etiqueta como tal — pero es real y auditable.
      { to: x.yieldVenue, data: call(SEL.totalAssets) }
    ];

    var userAt = q.length;
    if (account) {
      q.push(
        { to: c.rwax, data: call(SEL.balanceOf, ["address"], [account]) },
        { to: c.usdr, data: call(SEL.balanceOf, ["address"], [account]) },
        { to: c.sUSDR, data: call(SEL.balanceOf, ["address"], [account]) },
        { to: c.staking, data: call(SEL.balanceOf, ["address"], [account]) },
        { to: c.staking, data: call(SEL.earned, ["address"], [account]) },
        { to: c.rwax, data: call(SEL.allowance, ["address", "address"], [account, c.staking]) },
        { to: c.usdr, data: call(SEL.allowance, ["address", "address"], [account, c.sUSDR]) },
        { to: c.sUSDR, data: call(SEL.allowance, ["address", "address"], [account, c.usdrZapper]) }
      );
    }

    var pending = [multicall(q)];
    pending.push(account ? rpc("eth_getBalance", [account, "latest"]) : Promise.resolve(null));

    return Promise.all(pending).then(function (r) {
      var m = r[0], nativeBal = r[1];
      var u = function (i) { return m[i] === null ? null : decUint(m[i], 0); };
      var s = function (i) { return m[i] === null ? null : decInt(m[i], 0); };
      var b = function (i) { return m[i] === null ? null : decBool(m[i], 0); };
      var num = function (i, dec) { var v = u(i); return v === null ? null : fromUnits(v, dec); };

      var st = {
        live: true,
        nav: num(0, 18),
        premiumBps: s(1) === null ? null : Number(s(1)),
        marketOpen: b(2),
        sharePrice: num(3, 18),
        vaultAssets: num(4, 18),
        vaultShares: num(5, 18),
        strictMode: b(6),
        cooldownDays: u(7) === null ? null : Number(u(7)) / 86400,
        vestingDays: u(8) === null ? null : Number(u(8)) / 86400,
        mintFeeBps: u(9) === null ? null : Number(u(9)),
        redeemFeeBps: u(10) === null ? null : Number(u(10)),
        usdrSupply: num(11, 18),
        atmThresholdBps: u(12) === null ? null : Number(u(12)),
        atmEpochCap: num(13, 18),
        subsidyBps: u(14) === null ? null : Number(u(14)),
        stakedTotal: num(15, 18),
        rewardRate: num(16, 6),
        rewardsDuration: u(17) === null ? null : Number(u(17)),
        redemptionValue: num(18, 18),
        collateralUsdg: num(19, 6),
        rwaxSupply: num(20, 18),
        poolWeth: num(21, 18),
        targetDividendBps: u(22) === null ? null : Number(u(22)),
        yieldVenueTvl: num(23, 6),
        user: null
      };
      st.susdrApr = st.targetDividendBps === null ? null : st.targetDividendBps / 100;

      if (account) {
        st.user = {
          eth: nativeBal === null ? null : fromUnits(BigInt(nativeBal), 18),
          rwax: num(userAt + 0, 18),
          usdr: num(userAt + 1, 18),
          susdr: num(userAt + 2, 18),
          staked: num(userAt + 3, 18),
          earned: num(userAt + 4, 6),
          rwaxAllowanceStaking: u(userAt + 5),
          usdrAllowanceVault: u(userAt + 6),
          susdrAllowanceZapper: u(userAt + 7)
        };
      }

      // Derived figures the UI shows as headline numbers.
      st.stakingApr = null;
      if (st.rewardRate !== null && st.stakedTotal && st.nav) {
        var yearly = st.rewardRate * 31536000;           // USDG/yr
        var stakedUsd = st.stakedTotal * st.nav;         // USD staked
        if (stakedUsd > 0) st.stakingApr = (yearly / stakedUsd) * 100;
      }
      st.premiumPct = st.premiumBps === null ? null : st.premiumBps / 100;
      return st;
    });
  }

  // Quote a swap through the Uniswap V3 QuoterV2. Non-view, but `eth_call`
  // executes it fine, and it is the only honest way to preview a trade.
  var QUOTE_SINGLE = selector("quoteExactInputSingle((address,address,uint256,uint24,uint160))");
  function quoteEthToRwax(amountInWei) {
    if (!D.isLive) return Promise.resolve(null);
    var data = QUOTE_SINGLE +
      encAddr(D.external.WETH) + encAddr(D.contracts.rwax) +
      encUint(amountInWei) + encUint(D.poolFee) + encUint(0);
    return ethCall(D.external.quoter, data)
      .then(function (res) { return res && res !== "0x" ? decUint(res, 0) : null; })
      .catch(function () { return null; });
  }
  function quoteEthToUsdg(amountInWei) {
    var data = QUOTE_SINGLE +
      encAddr(D.external.WETH) + encAddr(D.external.USDG) +
      encUint(amountInWei) + encUint(D.bridgeFee) + encUint(0);
    return ethCall(D.external.quoter, data)
      .then(function (res) { return res && res !== "0x" ? decUint(res, 0) : null; })
      .catch(function () { return null; });
  }
  // The reverse leg, for exits. Without it an ETH redemption would have to send
  // a zero `minEthOut`, which is an open invitation to be sandwiched.
  function quoteUsdgToEth(amountInUsdg) {
    var data = QUOTE_SINGLE +
      encAddr(D.external.USDG) + encAddr(D.external.WETH) +
      encUint(amountInUsdg) + encUint(D.bridgeFee) + encUint(0);
    return ethCall(D.external.quoter, data)
      .then(function (res) { return res && res !== "0x" ? decUint(res, 0) : null; })
      .catch(function () { return null; });
  }
  function quoteRwaxToEth(amountInRwax) {
    if (!D.isLive) return Promise.resolve(null);
    var data = QUOTE_SINGLE +
      encAddr(D.contracts.rwax) + encAddr(D.external.WETH) +
      encUint(amountInRwax) + encUint(D.poolFee) + encUint(0);
    return ethCall(D.external.quoter, data)
      .then(function (res) { return res && res !== "0x" ? decUint(res, 0) : null; })
      .catch(function () { return null; });
  }

  // =========================================================================
  //  Writes
  // =========================================================================
  var CHAIN_HEX = "0x" + D.chainId.toString(16);

  function ensureChain(provider) {
    return provider.request({ method: "eth_chainId" }).then(function (id) {
      if (parseInt(id, 16) === D.chainId) return true;
      return provider.request({
        method: "wallet_switchEthereumChain",
        params: [{ chainId: CHAIN_HEX }]
      }).catch(function (err) {
        // 4902 = chain unknown to the wallet. Offer to add it rather than
        // leaving the user to copy RPC details off a docs page.
        if (err && (err.code === 4902 || err.code === -32603)) {
          return provider.request({
            method: "wallet_addEthereumChain",
            params: [{
              chainId: CHAIN_HEX,
              chainName: D.chainName,
              nativeCurrency: D.nativeCurrency,
              rpcUrls: [D.rpcUrl],
              blockExplorerUrls: [D.explorer]
            }]
          });
        }
        throw err;
      });
    });
  }

  function send(provider, from, to, data, value) {
    var tx = { from: from, to: to, data: data };
    if (value && BigInt(value) > 0n) tx.value = "0x" + BigInt(value).toString(16);
    return ensureChain(provider).then(function () {
      return provider.request({ method: "eth_sendTransaction", params: [tx] });
    });
  }

  // Wait for the receipt so the UI can report success rather than "submitted"
  // and then quietly diverge from reality.
  function waitForReceipt(hash, tries) {
    tries = tries || 90;
    return rpc("eth_getTransactionReceipt", [hash]).then(function (r) {
      if (r) return r;
      if (tries <= 0) return null;
      return new Promise(function (res) { setTimeout(res, 2000); })
        .then(function () { return waitForReceipt(hash, tries - 1); });
    });
  }

  // ERC-20 approval, only when the current allowance is short. Approves the
  // exact amount rather than an unbounded allowance.
  function ensureAllowance(provider, from, token, spender, amount, currentAllowance) {
    if (currentAllowance !== null && currentAllowance !== undefined && BigInt(currentAllowance) >= BigInt(amount)) {
      return Promise.resolve(null);
    }
    var data = encodeCall("approve(address,uint256)", ["address", "uint256"], [spender, amount]);
    return send(provider, from, token, data).then(function (h) { return waitForReceipt(h); });
  }

  // ---- Actions -----------------------------------------------------------
  // Each returns the tx hash. `minOut` guards are computed by the caller from
  // a live quote; none of these pass 0 silently.

  var ACTIONS = {
    // Senior: native ETH -> USDR (and optionally straight into sUSDR).
    depositEth: function (p, from, amountWei, minUsdgOut, minUsdrOut, wrap) {
      var data = encodeCall("zapInETH(uint256,uint256,bool)",
        ["uint256", "uint256", "bool"], [minUsdgOut, minUsdrOut, !!wrap]);
      return send(p, from, D.contracts.usdrZapper, data, amountWei);
    },
    // Senior exit: USDR -> ETH.
    redeemUsdrToEth: function (p, from, usdrIn, minUsdgOut, minEthOut) {
      var data = encodeCall("zapOutToETH(uint256,uint256,uint256,address)",
        ["uint256", "uint256", "uint256", "address"], [usdrIn, minUsdgOut, minEthOut, from]);
      return send(p, from, D.contracts.usdrZapper, data);
    },
    // Vault exit: sUSDR shares -> ETH, when the vault is not in strict mode.
    redeemSharesToEth: function (p, from, shares, minUsdgOut, minEthOut) {
      var data = encodeCall("zapOutSharesToETH(uint256,uint256,uint256,address)",
        ["uint256", "uint256", "uint256", "address"], [shares, minUsdgOut, minEthOut, from]);
      return send(p, from, D.contracts.usdrZapper, data);
    },
    // Junior: native ETH -> RWAX, optionally staked in the same transaction.
    buyRwaxWithEth: function (p, from, amountWei, minRwaxOut, stake) {
      var data = encodeCall("buyWithETH(uint256,bool,address)",
        ["uint256", "bool", "address"], [minRwaxOut, !!stake, from]);
      return send(p, from, D.contracts.zapper, data, amountWei);
    },
    // Junior exit: RWAX -> native ETH.
    sellRwaxForEth: function (p, from, rwaxIn, minEthOut) {
      var data = encodeCall("sellForETH(uint256,uint256,address)",
        ["uint256", "uint256", "address"], [rwaxIn, minEthOut, from]);
      return send(p, from, D.contracts.zapper, data);
    },
    stake: function (p, from, amount) {
      return send(p, from, D.contracts.staking, encodeCall("stake(uint256)", ["uint256"], [amount]));
    },
    // RWAXStaking names this `claim()`, not the Synthetix-conventional
    // `getReward()`. Calling the wrong one is an unexplained revert at click
    // time, so the name is asserted against the compiled ABI in the fork tests.
    claimRewards: function (p, from) {
      return send(p, from, D.contracts.staking, encodeCall("claim()", [], []));
    },
    unstake: function (p, from, amount) {
      return send(p, from, D.contracts.staking, encodeCall("unstake(uint256)", ["uint256"], [amount]));
    },
    exitStake: function (p, from) {
      return send(p, from, D.contracts.staking, encodeCall("exit()", [], []));
    },
    vaultDeposit: function (p, from, assets) {
      return send(p, from, D.contracts.sUSDR,
        encodeCall("deposit(uint256,address)", ["uint256", "address"], [assets, from]));
    },
    vaultCooldown: function (p, from, shares) {
      return send(p, from, D.contracts.sUSDR, encodeCall("cooldown(uint256)", ["uint256"], [shares]));
    },
    vaultClaim: function (p, from, ticketId) {
      return send(p, from, D.contracts.sUSDR,
        encodeCall("claim(uint256,address)", ["uint256", "address"], [ticketId, from]));
    }
  };

  // Slippage helper: `bps` off a quoted amount. Defaults to 1%, which is wide
  // enough for a thin launch book and tight enough to stop a sandwich.
  function minOut(quoted, bps) {
    if (quoted === null || quoted === undefined) return 0n;
    var b = BigInt(bps === undefined ? 100 : bps);
    return (BigInt(quoted) * (10000n - b)) / 10000n;
  }

  window.RWA = {
    config: D,
    ZERO: ZERO,
    // codec (exported for tests / console poking)
    selector: selector,
    encodeCall: encodeCall,
    decUint: decUint,
    decInt: decInt,
    // rpc
    rpc: rpc,
    ethCall: ethCall,
    multicall: multicall,
    // formatting
    fromUnits: fromUnits,
    toUnits: toUnits,
    fmt: fmt,
    fmtCompact: fmtCompact,
    shortAddr: shortAddr,
    // state
    loadState: loadState,
    quoteEthToRwax: quoteEthToRwax,
    quoteEthToUsdg: quoteEthToUsdg,
    quoteUsdgToEth: quoteUsdgToEth,
    quoteRwaxToEth: quoteRwaxToEth,
    // tx
    ensureChain: ensureChain,
    ensureAllowance: ensureAllowance,
    waitForReceipt: waitForReceipt,
    minOut: minOut,
    actions: ACTIONS,
    explorerTx: function (h) { return D.explorer + "/tx/" + h; },
    explorerAddr: function (a) { return D.explorer + "/address/" + a; }
  };
})();
